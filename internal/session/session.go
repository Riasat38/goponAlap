// Package session implements the chat protocol state machine.
// It never prints and never reads stdin: the UI calls methods (commands)
// and receives everything that happens through the Events channel.
//
// Locking rules:
//   - mu protects protocol state (state, peer key, flags).
//   - writeMu makes each outgoing frame atomic on the socket.
//   - Lock order is ALWAYS writeMu -> mu (never the reverse) to avoid deadlock.
//   - Events are emitted only after mu is released.
package session

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"goponAlap/internal/identity"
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

const eventBuffer = 64

type Session struct {
	conn net.Conn

	// own identity (read-only after New)
	selfPriv ed25519.PrivateKey // used for signatures in Phase 4
	selfDER  []byte
	selfFP   string

	writeMu sync.Mutex // serializes frames on the socket

	mu      sync.Mutex // guards the fields below
	state   State
	peerPub ed25519.PublicKey
	peerFP  string
	trusted bool // set only by the local user's /yes
	sentKey bool // we already sent our PUBKEY

	emitMu sync.Mutex // guards events/closed
	closed bool
	events chan Event

	closeOnce sync.Once
}

// New wraps an established connection. Own DER and fingerprint are
// computed once here.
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
		conn:     conn,
		selfPriv: self,
		selfDER:  der,
		selfFP:   identity.FormatFingerprint(fp),
		state:    Plaintext,
		events:   make(chan Event, eventBuffer),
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

// ---------- commands (called from the UI goroutine) ----------

// SendChat sends a CHAT_PLAIN message (Phase 3: plaintext only).
func (s *Session) SendChat(text string) error {
	if text == "" {
		return errors.New("empty message")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.Lock()
	st := s.state
	s.mu.Unlock()
	if !plainAllowed(st) {
		return fmt.Errorf("cannot send plaintext chat in state %s", st)
	}
	return s.send(wire.TypeChatPlain, []byte(text))
}

// SendPublicKey sends our PUBKEY (allowed only before verification).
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

// ConfirmPeer records the user's /yes (ok=true) or /no (ok=false)
// after comparing fingerprints out of band.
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
		s.trusted = false
		s.sentKey = false
		s.state = Plaintext
	}
	to := s.state
	s.mu.Unlock()

	s.emit(StateChanged{From: from, To: to})
	return nil
}

// StartKeyAgreement is implemented in Phase 4.
func (s *Session) StartKeyAgreement() error {
	return errors.New("key agreement is not implemented yet (Phase 4)")
}

// Close closes the connection; Run then emits Disconnected. Safe to call twice.
func (s *Session) Close() error {
	var err error
	s.closeOnce.Do(func() { err = s.conn.Close() })
	return err
}

// ---------- receive loop ----------

// Run reads frames until the connection ends. Start it with `go s.Run()`.
// It emits Disconnected as the final event and then closes Events().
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

func (s *Session) handleFrame(typ byte, payload []byte) {
	switch typ {
	case wire.TypeChatPlain:
		s.onChatPlain(payload)
	case wire.TypePubKey:
		s.onPubKey(payload)
	case wire.TypeKeyInit, wire.TypeKeyResponse, wire.TypeKeyTransport,
		wire.TypeChatSecure, wire.TypeAbort:
		s.emit(Warning{Msg: wire.TypeName(typ) + " not supported yet"})
	default:
		s.emit(Warning{Msg: "ignored " + wire.TypeName(typ) + " frame"})
	}
}

func (s *Session) onChatPlain(payload []byte) {
	s.mu.Lock()
	st := s.state
	s.mu.Unlock()

	if !plainAllowed(st) {
		s.emit(Warning{Msg: fmt.Sprintf(
			"plaintext message rejected in state %s (possible downgrade attack)", st)})
		return
	}
	s.emit(ChatReceived{Text: string(payload), Encrypted: false})
}

func (s *Session) onPubKey(der []byte) {
	s.writeMu.Lock() // we may auto-reply; lock order writeMu -> mu
	events, reply := s.processPubKey(der)
	var err error
	if reply {
		err = s.send(wire.TypePubKey, s.selfDER)
	}
	s.writeMu.Unlock()

	if err != nil {
		events = append(events, Warning{Msg: "failed to send own public key: " + err.Error()})
	}
	s.emit(events...)
}

// processPubKey updates state under mu and returns the events to emit
// and whether we must auto-reply with our own key.
func (s *Session) processPubKey(der []byte) (events []Event, reply bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.state >= PeerVerified {
		return []Event{Warning{Msg: "key change attempt rejected: peer already verified"}}, false
	}
	pub, err := identity.ParsePeerPublic(der)
	if err != nil {
		return []Event{Warning{Msg: "invalid PUBKEY ignored: " + err.Error()}}, false
	}
	fp, err := identity.Fingerprint(pub)
	if err != nil {
		return []Event{Warning{Msg: "invalid PUBKEY ignored: " + err.Error()}}, false
	}
	fpStr := identity.FormatFingerprint(fp)

	if s.state == KeyReceived && s.peerFP != fpStr {
		events = append(events, Warning{Msg: "peer sent a DIFFERENT public key; verify the new fingerprint"})
	}
	s.peerPub = pub
	s.peerFP = fpStr
	events = append(events, PeerKeyReceived{Fingerprint: fpStr})

	if s.state != KeyReceived {
		events = append(events, StateChanged{From: s.state, To: KeyReceived})
		s.state = KeyReceived
	}
	if !s.sentKey {
		s.sentKey = true
		reply = true
	}
	return events, reply
}

// ---------- helpers ----------

// send writes one frame. Caller MUST hold writeMu.
func (s *Session) send(typ byte, payload []byte) error {
	return wire.WriteFrame(s.conn, typ, payload)
}

func plainAllowed(st State) bool {
	return st == Plaintext || st == KeyReceived || st == PeerVerified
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

// finish emits the final event and closes the channel exactly once.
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
