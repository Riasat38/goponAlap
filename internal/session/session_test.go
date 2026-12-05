package session

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"goponAlap/internal/identity"
	"goponAlap/internal/seal"
	"goponAlap/internal/wire"
)

const waitTimeout = 2 * time.Second

// ================= helpers =================

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func start(t *testing.T, conn net.Conn) *Session {
	t.Helper()
	s, err := New(conn, newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	go s.Run()
	t.Cleanup(func() { s.Close() })
	return s
}

func newPair(t *testing.T) (*Session, *Session) {
	ca, cb := net.Pipe()
	return start(t, ca), start(t, cb)
}

func waitFor[T Event](t *testing.T, s *Session) T {
	t.Helper()
	timeout := time.After(waitTimeout)
	for {
		select {
		case ev, ok := <-s.Events():
			if !ok {
				var zero T
				t.Fatalf("event stream closed while waiting for %T", zero)
			}
			if e, ok := ev.(T); ok {
				return e
			}
		case <-timeout:
			var zero T
			t.Fatalf("timed out waiting for %T", zero)
		}
	}
}

func waitState(t *testing.T, s *Session, want State) {
	t.Helper()
	for {
		if e := waitFor[StateChanged](t, s); e.To == want {
			return
		}
	}
}

func waitFailedStep(t *testing.T, s *Session) VerifyStep {
	t.Helper()
	for {
		if st := waitFor[VerifyStep](t, s); !st.OK {
			return st
		}
	}
}

func exchangeKeys(t *testing.T, a, b *Session) {
	t.Helper()
	if err := a.SendPublicKey(); err != nil {
		t.Fatal(err)
	}
	if got := waitFor[PeerKeyReceived](t, b).Fingerprint; got != a.LocalFingerprint() {
		t.Fatalf("B saw fp %q, want A's %q", got, a.LocalFingerprint())
	}
	if got := waitFor[PeerKeyReceived](t, a).Fingerprint; got != b.LocalFingerprint() {
		t.Fatalf("A saw fp %q, want B's %q", got, b.LocalFingerprint())
	}
}

func verifiedPair(t *testing.T) (*Session, *Session) {
	t.Helper()
	a, b := newPair(t)
	exchangeKeys(t, a, b)
	if err := a.ConfirmPeer(true); err != nil {
		t.Fatal(err)
	}
	if err := b.ConfirmPeer(true); err != nil {
		t.Fatal(err)
	}
	return a, b
}

// rawPeer is a hand-driven (possibly malicious) peer on the other pipe end.
type rawPeer struct {
	t       *testing.T
	conn    net.Conn
	priv    ed25519.PrivateKey
	selfFP  [32]byte
	sessPub ed25519.PublicKey
	sessFP  [32]byte
}

func (r *rawPeer) write(typ byte, p []byte) {
	r.t.Helper()
	if err := wire.WriteFrame(r.conn, typ, p); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rawPeer) read(want byte) []byte {
	r.t.Helper()
	typ, p, err := wire.ReadFrame(r.conn)
	if err != nil || typ != want {
		r.t.Fatalf("raw peer got %s (err %v), want %s", wire.TypeName(typ), err, wire.TypeName(want))
	}
	return p
}

// newVerifiedRaw: session <-> raw peer, keys exchanged, session ran /yes.
func newVerifiedRaw(t *testing.T) (*Session, *rawPeer) {
	t.Helper()
	sessConn, rawConn := net.Pipe()
	s := start(t, sessConn)
	t.Cleanup(func() { rawConn.Close() })

	priv := newKey(t)
	pub := priv.Public().(ed25519.PublicKey)
	der, _ := identity.MarshalPublic(pub)
	fp, _ := identity.Fingerprint(pub)
	r := &rawPeer{t: t, conn: rawConn, priv: priv, selfFP: fp}

	r.write(wire.TypePubKey, der)
	sessPub, err := identity.ParsePeerPublic(r.read(wire.TypePubKey))
	if err != nil {
		t.Fatal(err)
	}
	r.sessPub = sessPub
	r.sessFP, _ = identity.Fingerprint(sessPub)

	waitFor[PeerKeyReceived](t, s)
	if err := s.ConfirmPeer(true); err != nil {
		t.Fatal(err)
	}
	return s, r
}

// startKA runs StartKeyAgreement in a goroutine (net.Pipe blocks until read).
func startKA(s *Session) <-chan error {
	ch := make(chan error, 1)
	go func() { ch <- s.StartKeyAgreement() }()
	return ch
}

// respond: raw peer acts as honest B for KEY_INIT{xA}; returns M2 payload.
func (r *rawPeer) respond(xA []byte) []byte {
	eph, _ := seal.NewEphemeral()
	xB := eph.PublicKey().Bytes()
	sig := ed25519.Sign(r.priv, seal.ResponseTranscript(r.sessFP, xA, xB))
	return append(append([]byte{}, xB...), sig...)
}

// initiate: raw peer acts as A and sends KEY_INIT.
func (r *rawPeer) initiate() (*ecdh.PrivateKey, []byte) {
	eph, _ := seal.NewEphemeral()
	xA := eph.PublicKey().Bytes()
	r.write(wire.TypeKeyInit, xA)
	return eph, xA
}

// transport: raw peer as honest A processes M2 and builds M3.
func (r *rawPeer) transport(eph *ecdh.PrivateKey, xA, m2 []byte) ([]byte, cipher.AEAD) {
	r.t.Helper()
	xB, sigB := m2[:seal.X25519Size], m2[seal.X25519Size:]
	if !ed25519.Verify(r.sessPub, seal.ResponseTranscript(r.selfFP, xA, xB), sigB) {
		r.t.Fatal("session's sigma_B does not verify")
	}
	pubB, _ := seal.ParseX25519(xB)
	ss, err := eph.ECDH(pubB)
	if err != nil {
		r.t.Fatal(err)
	}
	kek, _ := seal.DeriveKEK(ss, xA, xB)
	k, _ := seal.NewSessionKey()
	w, _ := seal.Wrap(kek, k)
	sigA := ed25519.Sign(r.priv, seal.TransportTranscript(r.sessFP, xA, xB, w))
	aead, _ := seal.NewAEAD(k)
	return append(append([]byte{}, w...), sigA...), aead
}

// ================= Phase 2-3 =================

func TestPlainChatRoundTrip(t *testing.T) {
	a, b := newPair(t)
	if err := a.SendChat("hello from A"); err != nil {
		t.Fatal(err)
	}
	if m := waitFor[ChatReceived](t, b); m.Text != "hello from A" || m.Encrypted {
		t.Fatalf("B got %+v", m)
	}
	if err := b.SendChat("hello from B"); err != nil {
		t.Fatal(err)
	}
	if m := waitFor[ChatReceived](t, a); m.Text != "hello from B" || m.Encrypted {
		t.Fatalf("A got %+v", m)
	}
}

func TestKeyExchangeAndVerify(t *testing.T) {
	a, b := newPair(t)
	exchangeKeys(t, a, b)
	if a.State() != KeyReceived || b.State() != KeyReceived {
		t.Fatalf("states A=%s B=%s", a.State(), b.State())
	}
	if err := a.ConfirmPeer(true); err != nil {
		t.Fatal(err)
	}
	if err := b.ConfirmPeer(true); err != nil {
		t.Fatal(err)
	}
	if a.State() != PeerVerified || b.State() != PeerVerified {
		t.Fatalf("states A=%s B=%s", a.State(), b.State())
	}
	if err := a.SendChat("still plain"); err != nil {
		t.Fatal(err)
	}
	if m := waitFor[ChatReceived](t, b); m.Text != "still plain" || m.Encrypted {
		t.Fatalf("B got %+v", m)
	}
	if err := a.SendPublicKey(); err == nil {
		t.Fatal("SendPublicKey allowed in PEER-VERIFIED")
	}
}

func TestConfirmPeerNo(t *testing.T) {
	a, b := newPair(t)
	exchangeKeys(t, a, b)
	if err := b.ConfirmPeer(false); err != nil {
		t.Fatal(err)
	}
	if b.State() != Plaintext {
		t.Fatalf("B state %s", b.State())
	}
	if _, ok := b.PeerFingerprint(); ok {
		t.Fatal("B kept peer key after /no")
	}
	if err := a.SendPublicKey(); err != nil {
		t.Fatal(err)
	}
	waitFor[PeerKeyReceived](t, b)
	if got := waitFor[PeerKeyReceived](t, a).Fingerprint; got != b.LocalFingerprint() {
		t.Fatal("B did not auto-reply after /no reset")
	}
}

func TestConfirmPeerWrongState(t *testing.T) {
	a, _ := newPair(t)
	if err := a.ConfirmPeer(true); err == nil {
		t.Fatal("ConfirmPeer allowed in PLAINTEXT")
	}
}

func TestKeyChangeRejectedAfterVerify(t *testing.T) {
	s, r := newVerifiedRaw(t)
	before, _ := s.PeerFingerprint()
	der2, _ := identity.MarshalPublic(newKey(t).Public().(ed25519.PublicKey))
	r.write(wire.TypePubKey, der2)
	if w := waitFor[Warning](t, s); !strings.Contains(w.Msg, "key change") {
		t.Fatalf("unexpected warning %q", w.Msg)
	}
	if after, _ := s.PeerFingerprint(); after != before || s.State() != PeerVerified {
		t.Fatal("verified peer key was replaced")
	}
}

func TestInvalidPubKeyIgnored(t *testing.T) {
	sessConn, raw := net.Pipe()
	s := start(t, sessConn)
	t.Cleanup(func() { raw.Close() })
	if err := wire.WriteFrame(raw, wire.TypePubKey, []byte("not a key")); err != nil {
		t.Fatal(err)
	}
	if w := waitFor[Warning](t, s); !strings.Contains(w.Msg, "invalid PUBKEY") {
		t.Fatalf("unexpected warning %q", w.Msg)
	}
	if s.State() != Plaintext {
		t.Fatalf("state %s", s.State())
	}
}

func TestDisconnect(t *testing.T) {
	a, b := newPair(t)
	a.Close()
	if d := waitFor[Disconnected](t, b); d.Err != nil {
		t.Fatalf("B: %v", d.Err)
	}
	if d := waitFor[Disconnected](t, a); d.Err != nil {
		t.Fatalf("A: %v", d.Err)
	}
}

// ================= Phase 4-5 =================

func TestKeyAgreementRequiresVerification(t *testing.T) {
	a, b := newPair(t)
	if err := a.StartKeyAgreement(); err == nil {
		t.Fatal("key agreement allowed in PLAINTEXT")
	}
	exchangeKeys(t, a, b) // keys exchanged but NOT confirmed
	if err := a.StartKeyAgreement(); err == nil {
		t.Fatal("key agreement allowed before /yes")
	}
}

func TestUntrustedResponderRefuses(t *testing.T) {
	sessConn, rawConn := net.Pipe()
	s := start(t, sessConn)
	t.Cleanup(func() { rawConn.Close() })
	r := &rawPeer{t: t, conn: rawConn}

	r.initiate()
	r.read(wire.TypeAbort)
	if st := waitFailedStep(t, s); !strings.HasPrefix(st.Name, "B0") {
		t.Fatalf("failed step %q, want B0", st.Name)
	}
	if s.State() != Plaintext {
		t.Fatalf("state %s, want PLAINTEXT", s.State())
	}
}

func TestKeyAgreementSecureChatAndRekey(t *testing.T) {
	a, b := verifiedPair(t)

	if err := a.StartKeyAgreement(); err != nil {
		t.Fatal(err)
	}
	waitState(t, a, Secure)
	waitState(t, b, Secure)

	for i := 0; i < 3; i++ {
		msg := fmt.Sprintf("secret %d", i)
		if err := a.SendChat(msg); err != nil {
			t.Fatal(err)
		}
		if m := waitFor[ChatReceived](t, b); m.Text != msg || !m.Encrypted {
			t.Fatalf("B got %+v", m)
		}
	}
	if err := b.SendChat("from B"); err != nil {
		t.Fatal(err)
	}
	if m := waitFor[ChatReceived](t, a); m.Text != "from B" || !m.Encrypted {
		t.Fatalf("A got %+v", m)
	}

	// rekey, initiated by the OTHER side this time
	if err := b.StartKeyAgreement(); err != nil {
		t.Fatal(err)
	}
	waitState(t, b, Secure)
	waitState(t, a, Secure)
	if err := a.SendChat("after rekey"); err != nil {
		t.Fatal(err)
	}
	if m := waitFor[ChatReceived](t, b); m.Text != "after rekey" || !m.Encrypted {
		t.Fatalf("B got %+v", m)
	}
}

func TestInitiatorRejectsTamperedSigmaB(t *testing.T) {
	s, r := newVerifiedRaw(t)
	errc := startKA(s)
	xA := r.read(wire.TypeKeyInit)
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	m2 := r.respond(xA)
	m2[len(m2)-1] ^= 0x01 // flip one bit of sigma_B
	r.write(wire.TypeKeyResponse, m2)
	r.read(wire.TypeAbort)

	if st := waitFailedStep(t, s); !strings.HasPrefix(st.Name, "A2") {
		t.Fatalf("failed step %q, want A2", st.Name)
	}
	if s.State() != PeerVerified {
		t.Fatalf("state %s", s.State())
	}
}

func TestInitiatorRejectsReplayedResponse(t *testing.T) {
	s, r := newVerifiedRaw(t)

	// run 1: honest
	errc := startKA(s)
	xA1 := r.read(wire.TypeKeyInit)
	<-errc
	oldM2 := r.respond(xA1)
	r.write(wire.TypeKeyResponse, oldM2)
	r.read(wire.TypeKeyTransport)
	waitState(t, s, Secure)

	// run 2: attacker replays the M2 recorded in run 1
	errc = startKA(s)
	r.read(wire.TypeKeyInit)
	<-errc
	r.write(wire.TypeKeyResponse, oldM2)
	r.read(wire.TypeAbort)
	if st := waitFailedStep(t, s); !strings.HasPrefix(st.Name, "A2") {
		t.Fatalf("failed step %q, want A2", st.Name)
	}
}

func TestInitiatorRejectsLowOrderXB(t *testing.T) {
	s, r := newVerifiedRaw(t)
	errc := startKA(s)
	xA := r.read(wire.TypeKeyInit)
	<-errc
	zero := make([]byte, seal.X25519Size)
	sig := ed25519.Sign(r.priv, seal.ResponseTranscript(r.sessFP, xA, zero)) // validly signed!
	r.write(wire.TypeKeyResponse, append(zero, sig...))
	r.read(wire.TypeAbort)
	if st := waitFailedStep(t, s); !strings.HasPrefix(st.Name, "A3") {
		t.Fatalf("failed step %q, want A3", st.Name)
	}
}

func TestResponderRejectsTamperedW(t *testing.T) {
	s, r := newVerifiedRaw(t)
	eph, xA := r.initiate()
	m2 := r.read(wire.TypeKeyResponse)
	m3, _ := r.transport(eph, xA, m2)
	m3[0] ^= 0x01 // flip one bit of W
	r.write(wire.TypeKeyTransport, m3)
	r.read(wire.TypeAbort)

	if st := waitFailedStep(t, s); !strings.HasPrefix(st.Name, "B2") {
		t.Fatalf("failed step %q, want B2", st.Name)
	}
	if s.State() != PeerVerified {
		t.Fatalf("state %s", s.State())
	}
}

func TestResponderSecureChatDowngradeAndReplay(t *testing.T) {
	s, r := newVerifiedRaw(t)
	eph, xA := r.initiate()
	m2 := r.read(wire.TypeKeyResponse)
	m3, aead := r.transport(eph, xA, m2)
	r.write(wire.TypeKeyTransport, m3)
	waitState(t, s, Secure)

	f0 := seal.SealMessage(aead, seal.DirA, 0, []byte("top secret"))
	r.write(wire.TypeChatSecure, f0)
	if m := waitFor[ChatReceived](t, s); m.Text != "top secret" || !m.Encrypted {
		t.Fatalf("got %+v", m)
	}

	// session's reply is encrypted with direction B, counter 0
	errc := make(chan error, 1)
	go func() { errc <- s.SendChat("reply") }()
	p := r.read(wire.TypeChatSecure)
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if got, err := seal.OpenMessage(aead, seal.DirB, 0, p); err != nil || string(got) != "reply" {
		t.Fatalf("decrypt reply: %q %v", got, err)
	}

	// downgrade: injected plaintext is rejected
	r.write(wire.TypeChatPlain, []byte("evil plaintext"))
	if w := waitFor[Warning](t, s); !strings.Contains(w.Msg, "rejected") {
		t.Fatalf("unexpected warning %q", w.Msg)
	}

	// replay of f0 -> warning and connection closed
	r.write(wire.TypeChatSecure, f0)
	if w := waitFor[Warning](t, s); !strings.Contains(w.Msg, "tampered") {
		t.Fatalf("unexpected warning %q", w.Msg)
	}
	waitFor[Disconnected](t, s)
}

func TestSimultaneousKeyAgreeAborts(t *testing.T) {
	s, r := newVerifiedRaw(t)
	errc := startKA(s)
	r.read(wire.TypeKeyInit)
	<-errc
	r.initiate() // raw peer also runs /keyagree
	r.read(wire.TypeAbort)
	if w := waitFor[Warning](t, s); !strings.Contains(w.Msg, "simultaneous") {
		t.Fatalf("unexpected warning %q", w.Msg)
	}
	if s.State() != PeerVerified {
		t.Fatalf("state %s", s.State())
	}
}

func TestPlaintextDisabledAfterAbort(t *testing.T) {
	s, r := newVerifiedRaw(t)
	eph, xA := r.initiate()
	m2 := r.read(wire.TypeKeyResponse)
	m3, _ := r.transport(eph, xA, m2)
	r.write(wire.TypeKeyTransport, m3)
	waitState(t, s, Secure)

	r.write(wire.TypeAbort, nil) // forged/unauthenticated ABORT
	waitState(t, s, PeerVerified)
	if err := s.SendChat("should not go out in clear"); err == nil {
		t.Fatal("plaintext allowed after a secure session (downgrade)")
	}
}
