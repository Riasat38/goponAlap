// Package session implements the chat protocol state machine.
// It never prints and never reads stdin: the UI calls methods (commands)
// and receives everything that happens through the Events channel.
//
// Locking rules:
//   - mu protects protocol state (state, keys, counters).
//   - writeMu makes each outgoing frame atomic on the socket and keeps
//     frames in the same order as the state changes that produced them.
//   - Lock order is ALWAYS writeMu -> mu (never the reverse).
//   - Events are emitted only after mu is released.
package session

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"goponAlap/internal/identity"
	"goponAlap/internal/seal"
	"goponAlap/internal/wire"
)

type State int

const (
	Plaintext State = iota
	KeyReceived
	PeerVerified
	KeyAgreement
	Secure
)

func (st State) String() string {
	switch st {
	case Plaintext:
		return "PLAINTEXT"
	case KeyReceived:
		return "KEY-RECEIVED"
	case PeerVerified:
		return "PEER-VERIFIED"
	case KeyAgreement:
		return "KEY-AGREEMENT"
	case Secure:
		return "SECURE"
	default:
		return fmt.Sprintf("State(%d)", int(st))
	}
}

type role int

const (
	roleNone      role = iota
	roleInitiator      // A: ran /keyagree, generates K
	roleResponder      // B: answered KEY_INIT
)

const eventBuffer = 64

// MaxChatLen keeps a CHAT_SECURE frame within wire.MaxFrame:
// 1 (type) + 8 (counter) + 16 (GCM tag) + message <= MaxFrame.
const MaxChatLen = wire.MaxFrame - 1 - seal.CtrSize - 16

type outFrame struct {
	typ     byte
	payload []byte
}

type Session struct {
	conn net.Conn

	// own identity (read-only after New)
	selfPriv  ed25519.PrivateKey
	selfDER   []byte
	selfFP    string
	selfFPRaw [32]byte

	writeMu sync.Mutex

	mu         sync.Mutex
	state      State
	peerPub    ed25519.PublicKey
	peerFP     string
	peerFPRaw  [32]byte
	trusted    bool // set only by the local user's /yes
	sentKey    bool // we already sent our PUBKEY
	everSecure bool // once SECURE, plaintext is never allowed again on this connection

	// key agreement in progress (Phase 4)
	role role
	eph  *ecdh.PrivateKey // own ephemeral X25519 private key
	xA   []byte           // initiator's ephemeral public key
	xB   []byte           // responder's ephemeral public key

	// secure channel (Phase 5)
	aead    cipher.AEAD
	sendDir uint32
	recvDir uint32
	sendCtr uint64
	recvCtr uint64

	emitMu sync.Mutex
	closed bool
	events chan Event

	closeOnce sync.Once
}

func New(conn net.Conn, self ed25519.PrivateKey) (*Session, error) {
	if conn == nil {
		return nil, errors.New("session: nil connection")
	}
	if len(self) != ed25519.PrivateKeySize {
		return nil, errors.New("session: invalid identity key")
	}
	pub := self.Public().(ed25519.PublicKey)
	der, err := identity.MarshalPublic(pub)
	if err != nil {
		return nil, err
	}
	fp, err := identity.Fingerprint(pub)
	if err != nil {
		return nil, err
	}
	return &Session{
		conn:      conn,
		selfPriv:  self,
		selfDER:   der,
		selfFP:    identity.FormatFingerprint(fp),
		selfFPRaw: fp,
		state:     Plaintext,
		events:    make(chan Event, eventBuffer),
	}, nil
}

// ---------- queries ----------

func (s *Session) Events() <-chan Event { return s.events }

func (s *Session) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *Session) LocalFingerprint() string { return s.selfFP }

func (s *Session) PeerFingerprint() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.peerFP, s.peerPub != nil
}

// ---------- commands (UI goroutine) ----------

// SendChat encrypts in SECURE, sends plaintext only where allowed.
func (s *Session) SendChat(text string) error {
	if text == "" {
		return errors.New("empty message")
	}
	if len(text) > MaxChatLen {
		return fmt.Errorf("message too long (max %d bytes)", MaxChatLen)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.Lock()
	st := s.state
	switch {
	case st == Secure:
		payload := seal.SealMessage(s.aead, s.sendDir, s.sendCtr, []byte(text))
		s.sendCtr++
		s.mu.Unlock()
		return s.send(wire.TypeChatSecure, payload)
	case s.plainAllowedLocked():
		s.mu.Unlock()
		return s.send(wire.TypeChatPlain, []byte(text))
	case st == KeyAgreement:
		s.mu.Unlock()
		return errors.New("key agreement in progress, message NOT sent")
	case s.everSecure:
		s.mu.Unlock()
		return errors.New("plaintext is disabled after a secure session: run /keyagree, message NOT sent")
	default:
		s.mu.Unlock()
		return fmt.Errorf("cannot send chat in state %s", st)
	}
}

func (s *Session) SendPublicKey() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.Lock()
	st := s.state
	if st != Plaintext && st != KeyReceived {
		s.mu.Unlock()
		return fmt.Errorf("cannot send public key in state %s", st)
	}
	s.sentKey = true
	s.mu.Unlock()

	return s.send(wire.TypePubKey, s.selfDER)
}

func (s *Session) ConfirmPeer(ok bool) error {
	s.mu.Lock()
	if s.state != KeyReceived {
		st := s.state
		s.mu.Unlock()
		return fmt.Errorf("no peer key waiting for confirmation (state %s)", st)
	}
	from := s.state
	if ok {
		s.trusted = true
		s.state = PeerVerified
	} else {
		s.peerPub = nil
		s.peerFP = ""
		s.peerFPRaw = [32]byte{}
		s.trusted = false
		s.sentKey = false
		s.state = Plaintext
	}
	to := s.state
	s.mu.Unlock()

	s.emit(StateChanged{From: from, To: to})
	return nil
}

// StartKeyAgreement: this side becomes A (initiator) and sends M1 = KEY_INIT{X_A}.
// From SECURE this is a rekey.
func (s *Session) StartKeyAgreement() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.Lock()
	st := s.state
	if st == KeyAgreement {
		s.mu.Unlock()
		return errors.New("key agreement already in progress")
	}
	if !s.trusted || (st != PeerVerified && st != Secure) {
		s.mu.Unlock()
		return fmt.Errorf("peer not verified (state %s): use /sendkey and /yes first", st)
	}
	eph, err := seal.NewEphemeral()
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.resetCryptoLocked()
	s.role = roleInitiator
	s.eph = eph
	s.xA = eph.PublicKey().Bytes()
	s.state = KeyAgreement
	xA := s.xA
	s.mu.Unlock()

	// emit BEFORE sending so this event is printed before the peer's reply events
	s.emit(StateChanged{From: st, To: KeyAgreement})
	return s.send(wire.TypeKeyInit, xA)
}

func (s *Session) Close() error {
	var err error
	s.closeOnce.Do(func() { err = s.conn.Close() })
	return err
}

// ---------- receive loop ----------

func (s *Session) Run() {
	var err error
	for {
		var typ byte
		var payload []byte
		typ, payload, err = wire.ReadFrame(s.conn)
		if err != nil {
			break
		}
		s.handleFrame(typ, payload)
	}
	s.Close()
	if isCleanClose(err) {
		err = nil
	}
	s.finish(Disconnected{Err: err})
}

func (s *Session) handleFrame(typ byte, p []byte) {
	switch typ {
	case wire.TypeChatPlain:
		s.onChatPlain(p)
	case wire.TypeChatSecure:
		s.onChatSecure(p)
	case wire.TypePubKey:
		s.locked(func() ([]Event, *outFrame) { return s.onPubKeyLocked(p) })
	case wire.TypeKeyInit:
		s.locked(func() ([]Event, *outFrame) { return s.onKeyInitLocked(p) })
	case wire.TypeKeyResponse:
		s.locked(func() ([]Event, *outFrame) { return s.onKeyResponseLocked(p) })
	case wire.TypeKeyTransport:
		s.locked(func() ([]Event, *outFrame) { return s.onKeyTransportLocked(p) })
	case wire.TypeAbort:
		s.locked(s.onAbortLocked)
	default:
		s.emit(Warning{Msg: "ignored " + wire.TypeName(typ) + " frame"})
	}
}

// locked runs f with writeMu and mu held (in that order), sends the frame f
// returns (if any) after releasing mu, then emits f's events.
func (s *Session) locked(f func() ([]Event, *outFrame)) {
	s.writeMu.Lock()
	s.mu.Lock()
	events, out := f()
	s.mu.Unlock()
	if out != nil {
		if err := s.send(out.typ, out.payload); err != nil {
			events = append(events, Warning{Msg: "sending " + wire.TypeName(out.typ) + " failed: " + err.Error()})
		}
	}
	s.writeMu.Unlock()
	s.emit(events...)
}

// ---------- Phase 2-3 handlers ----------

func (s *Session) onChatPlain(p []byte) {
	s.mu.Lock()
	allowed, st := s.plainAllowedLocked(), s.state
	s.mu.Unlock()

	if !allowed {
		s.emit(Warning{Msg: fmt.Sprintf(
			"plaintext message rejected in state %s (possible downgrade attack)", st)})
		return
	}
	s.emit(ChatReceived{Text: string(p), Encrypted: false})
}

func (s *Session) onPubKeyLocked(der []byte) ([]Event, *outFrame) {
	if s.state >= PeerVerified {
		return []Event{Warning{Msg: "key change attempt rejected: peer already verified"}}, nil
	}
	pub, err := identity.ParsePeerPublic(der)
	if err != nil {
		return []Event{Warning{Msg: "invalid PUBKEY ignored: " + err.Error()}}, nil
	}
	fp, err := identity.Fingerprint(pub)
	if err != nil {
		return []Event{Warning{Msg: "invalid PUBKEY ignored: " + err.Error()}}, nil
	}
	fpStr := identity.FormatFingerprint(fp)

	var events []Event
	if s.state == KeyReceived && s.peerFP != fpStr {
		events = append(events, Warning{Msg: "peer sent a DIFFERENT public key; verify the new fingerprint"})
	}
	s.peerPub, s.peerFP, s.peerFPRaw = pub, fpStr, fp
	events = append(events, PeerKeyReceived{Fingerprint: fpStr})

	if s.state != KeyReceived {
		events = append(events, StateChanged{From: s.state, To: KeyReceived})
		s.state = KeyReceived
	}
	if !s.sentKey {
		s.sentKey = true
		return events, &outFrame{typ: wire.TypePubKey, payload: s.selfDER}
	}
	return events, nil
}

// ---------- Phase 4: key agreement ----------

// B receives M1 = KEY_INIT{X_A}; replies M2 = KEY_RESPONSE{X_B || sigma_B}.
func (s *Session) onKeyInitLocked(xA []byte) ([]Event, *outFrame) {
	if s.state == KeyAgreement {
		return s.abortLocked([]Event{Warning{
			Msg: "unexpected KEY_INIT during key agreement (simultaneous /keyagree?): retry from ONE side"}})
	}
	// [B0] trusted peer, correct state, valid X_A
	if !s.trusted || (s.state != PeerVerified && s.state != Secure) {
		return []Event{
			VerifyStep{Name: "B0 KEY_INIT check", OK: false, Detail: "peer not verified (state " + s.state.String() + ")"},
			Warning{Msg: "KEY_INIT rejected: verify the peer first (ABORT sent)"},
		}, &outFrame{typ: wire.TypeAbort}
	}
	if _, err := seal.ParseX25519(xA); err != nil {
		return s.abortLocked([]Event{VerifyStep{Name: "B0 KEY_INIT check", OK: false, Detail: err.Error()}})
	}
	eph, err := seal.NewEphemeral()
	if err != nil {
		return s.abortLocked([]Event{VerifyStep{Name: "B0 KEY_INIT check", OK: false, Detail: err.Error()}})
	}
	xB := eph.PublicKey().Bytes()
	// sigma_B = Sign(sk_B, "CHATv1 RESPONSE" || fp_A || X_A || X_B)
	sigB := ed25519.Sign(s.selfPriv, seal.ResponseTranscript(s.peerFPRaw, xA, xB))

	from := s.state
	s.resetCryptoLocked() // rekey from SECURE drops the old key
	s.role = roleResponder
	s.eph = eph
	s.xA = append([]byte(nil), xA...)
	s.xB = xB
	s.state = KeyAgreement

	events := []Event{
		VerifyStep{Name: "B0 KEY_INIT check", OK: true, Detail: "peer verified, X_A is a 32-byte X25519 key"},
		StateChanged{From: from, To: KeyAgreement},
	}
	payload := append(append([]byte{}, xB...), sigB...)
	return events, &outFrame{typ: wire.TypeKeyResponse, payload: payload}
}

// A receives M2; verifies A1-A4; generates and sends K in M3 = KEY_TRANSPORT{W || sigma_A}.
func (s *Session) onKeyResponseLocked(p []byte) ([]Event, *outFrame) {
	if s.state != KeyAgreement || s.role != roleInitiator {
		return []Event{Warning{Msg: "KEY_RESPONSE ignored in state " + s.state.String()}}, nil
	}
	var events []Event
	ok := func(name, detail string) {
		events = append(events, VerifyStep{Name: name, OK: true, Detail: detail})
	}
	fail := func(name, detail string) ([]Event, *outFrame) {
		return s.abortLocked(append(events, VerifyStep{Name: name, OK: false, Detail: detail}))
	}

	// [A1] length
	if len(p) != seal.X25519Size+seal.SigSize {
		return fail("A1 length", fmt.Sprintf("got %d bytes, want %d", len(p), seal.X25519Size+seal.SigSize))
	}
	xB, sigB := p[:seal.X25519Size], p[seal.X25519Size:]
	ok("A1 length", "96 bytes (X_B 32 + sigma_B 64)")

	// [A2] sigma_B over OUR fingerprint and OUR fresh X_A
	if !ed25519.Verify(s.peerPub, seal.ResponseTranscript(s.selfFPRaw, s.xA, xB), sigB) {
		return fail("A2 signature sigma_B", "does not verify under the trusted peer key")
	}
	ok("A2 signature sigma_B", "valid: peer is authentic, live, and answered OUR X_A")

	// [A3] X25519 shared secret (all-zero result -> error)
	pubB, err := seal.ParseX25519(xB)
	if err != nil {
		return fail("A3 X25519", err.Error())
	}
	ss, err := s.eph.ECDH(pubB)
	if err != nil {
		return fail("A3 X25519", err.Error())
	}
	ok("A3 X25519", "shared secret computed (non-zero)")

	// [A4] KEK, K, W, sigma_A
	kek, err := seal.DeriveKEK(ss, s.xA, xB)
	if err != nil {
		return fail("A4 key transport", err.Error())
	}
	k, err := seal.NewSessionKey()
	if err != nil {
		return fail("A4 key transport", err.Error())
	}
	w, err := seal.Wrap(kek, k)
	if err != nil {
		return fail("A4 key transport", err.Error())
	}
	aead, err := seal.NewAEAD(k)
	if err != nil {
		return fail("A4 key transport", err.Error())
	}
	sigA := ed25519.Sign(s.selfPriv, seal.TransportTranscript(s.peerFPRaw, s.xA, xB, w))
	clear(ss)
	clear(kek)
	clear(k)
	ok("A4 key transport", "K = 32 random bytes, wrapped under HKDF(X25519) KEK, signed (sigma_A)")

	events = append(events, s.enterSecureLocked(aead, seal.DirA, seal.DirB))
	payload := append(append([]byte{}, w...), sigA...)
	return events, &outFrame{typ: wire.TypeKeyTransport, payload: payload}
}

// B receives M3; verifies B1-B4; recovers K.
func (s *Session) onKeyTransportLocked(p []byte) ([]Event, *outFrame) {
	if s.state != KeyAgreement || s.role != roleResponder {
		return []Event{Warning{Msg: "KEY_TRANSPORT ignored in state " + s.state.String()}}, nil
	}
	var events []Event
	ok := func(name, detail string) {
		events = append(events, VerifyStep{Name: name, OK: true, Detail: detail})
	}
	fail := func(name, detail string) ([]Event, *outFrame) {
		return s.abortLocked(append(events, VerifyStep{Name: name, OK: false, Detail: detail}))
	}

	// [B1] length
	if len(p) != seal.WrappedSize+seal.SigSize {
		return fail("B1 length", fmt.Sprintf("got %d bytes, want %d", len(p), seal.WrappedSize+seal.SigSize))
	}
	w, sigA := p[:seal.WrappedSize], p[seal.WrappedSize:]
	ok("B1 length", "112 bytes (W 48 + sigma_A 64)")

	// [B2] sigma_A over OUR fingerprint, both ephemerals, and W
	if !ed25519.Verify(s.peerPub, seal.TransportTranscript(s.selfFPRaw, s.xA, s.xB, w), sigA) {
		return fail("B2 signature sigma_A", "does not verify under the trusted peer key")
	}
	ok("B2 signature sigma_A", "valid: authentic sender, W unmodified, fresh (covers OUR X_B), meant for us")

	// [B3] X25519 shared secret
	pubA, err := seal.ParseX25519(s.xA)
	if err != nil {
		return fail("B3 X25519", err.Error())
	}
	ss, err := s.eph.ECDH(pubA)
	if err != nil {
		return fail("B3 X25519", err.Error())
	}
	ok("B3 X25519", "shared secret computed (non-zero)")

	// [B4] KEK and unwrap K (GCM tag = integrity of K)
	kek, err := seal.DeriveKEK(ss, s.xA, s.xB)
	if err != nil {
		return fail("B4 unwrap K", err.Error())
	}
	k, err := seal.Unwrap(kek, w)
	if err != nil {
		return fail("B4 unwrap K", err.Error())
	}
	aead, err := seal.NewAEAD(k)
	if err != nil {
		return fail("B4 unwrap K", err.Error())
	}
	clear(ss)
	clear(kek)
	clear(k)
	ok("B4 unwrap K", "GCM tag valid, 32-byte AES-256 session key recovered (confidential)")

	events = append(events, s.enterSecureLocked(aead, seal.DirB, seal.DirA))
	return events, nil
}

func (s *Session) onAbortLocked() ([]Event, *outFrame) {
	if s.state != KeyAgreement && s.state != Secure {
		return []Event{Warning{Msg: "ABORT ignored in state " + s.state.String()}}, nil
	}
	from := s.state
	s.resetCryptoLocked()
	s.state = PeerVerified
	return []Event{
		StateChanged{From: from, To: PeerVerified},
		Warning{Msg: "peer sent ABORT: session key discarded, run /keyagree to retry"},
	}, nil
}

// abortLocked: local failure -> discard everything, back to PEER-VERIFIED, send ABORT.
func (s *Session) abortLocked(events []Event) ([]Event, *outFrame) {
	from := s.state
	s.resetCryptoLocked()
	s.state = PeerVerified
	if from != PeerVerified {
		events = append(events, StateChanged{From: from, To: PeerVerified})
	}
	events = append(events, Warning{Msg: "key agreement aborted (ABORT sent to peer)"})
	return events, &outFrame{typ: wire.TypeAbort}
}

func (s *Session) enterSecureLocked(aead cipher.AEAD, sendDir, recvDir uint32) Event {
	from := s.state
	s.resetCryptoLocked() // discards ephemerals (forward secrecy), zeroes counters
	s.aead = aead
	s.sendDir, s.recvDir = sendDir, recvDir
	s.state = Secure
	s.everSecure = true
	return StateChanged{From: from, To: Secure}
}

func (s *Session) resetCryptoLocked() {
	s.role = roleNone
	s.eph = nil
	s.xA, s.xB = nil, nil
	s.aead = nil
	s.sendDir, s.recvDir = 0, 0
	s.sendCtr, s.recvCtr = 0, 0
}

// ---------- Phase 5: encrypted chat ----------

func (s *Session) onChatSecure(p []byte) {
	s.mu.Lock()
	if s.state != Secure {
		st := s.state
		s.mu.Unlock()
		s.emit(Warning{Msg: "CHAT_SECURE ignored in state " + st.String()})
		return
	}
	msg, err := seal.OpenMessage(s.aead, s.recvDir, s.recvCtr, p)
	if err == nil {
		s.recvCtr++
	}
	s.mu.Unlock()

	if err != nil {
		s.emit(Warning{Msg: "tampered / replayed / reordered message (" + err.Error() + "): closing connection"})
		s.Close()
		return
	}
	s.emit(ChatReceived{Text: string(msg), Encrypted: true})
}

// ---------- helpers ----------

// send writes one frame. Caller MUST hold writeMu.
func (s *Session) send(typ byte, payload []byte) error {
	return wire.WriteFrame(s.conn, typ, payload)
}

func (s *Session) plainAllowedLocked() bool {
	return !s.everSecure &&
		(s.state == Plaintext || s.state == KeyReceived || s.state == PeerVerified)
}

// emit delivers events to the UI. Never call while holding mu.
func (s *Session) emit(evs ...Event) {
	s.emitMu.Lock()
	defer s.emitMu.Unlock()
	if s.closed {
		return
	}
	for _, ev := range evs {
		s.events <- ev
	}
}

func (s *Session) finish(ev Event) {
	s.emitMu.Lock()
	defer s.emitMu.Unlock()
	if s.closed {
		return
	}
	s.events <- ev
	s.closed = true
	close(s.events)
}

func isCleanClose(err error) bool {
	return err == nil ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.ErrClosedPipe)
}
