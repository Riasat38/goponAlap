package session

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strings"
	"testing"
	"time"

	"goponAlap/internal/identity"
	"goponAlap/internal/wire"
)

const waitTimeout = 2 * time.Second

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

// newPair returns two sessions connected by an in-memory pipe.
func newPair(t *testing.T) (*Session, *Session) {
	ca, cb := net.Pipe()
	return start(t, ca), start(t, cb)
}

// waitFor returns the next event of type T, skipping other events.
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

func exchangeKeys(t *testing.T, a, b *Session) {
	t.Helper()
	if err := a.SendPublicKey(); err != nil {
		t.Fatal(err)
	}
	if got := waitFor[PeerKeyReceived](t, b).Fingerprint; got != a.LocalFingerprint() {
		t.Fatalf("B saw fp %q, want A's %q", got, a.LocalFingerprint())
	}
	if got := waitFor[PeerKeyReceived](t, a).Fingerprint; got != b.LocalFingerprint() {
		t.Fatalf("A saw fp %q, want B's %q (auto-reply)", got, b.LocalFingerprint())
	}
}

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
		t.Fatalf("states A=%s B=%s, want KEY-RECEIVED", a.State(), b.State())
	}
	if fp, ok := a.PeerFingerprint(); !ok || fp != b.LocalFingerprint() {
		t.Fatal("A stored wrong peer fingerprint")
	}

	if err := a.ConfirmPeer(true); err != nil {
		t.Fatal(err)
	}
	if err := b.ConfirmPeer(true); err != nil {
		t.Fatal(err)
	}
	if a.State() != PeerVerified || b.State() != PeerVerified {
		t.Fatalf("states A=%s B=%s, want PEER-VERIFIED", a.State(), b.State())
	}

	// plaintext chat still allowed before key agreement
	if err := a.SendChat("still plain"); err != nil {
		t.Fatal(err)
	}
	if m := waitFor[ChatReceived](t, b); m.Text != "still plain" {
		t.Fatalf("B got %+v", m)
	}

	// sending a key after verification is refused locally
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
		t.Fatalf("B state %s, want PLAINTEXT", b.State())
	}
	if _, ok := b.PeerFingerprint(); ok {
		t.Fatal("B kept peer key after /no")
	}

	// sentKey was reset: when A re-sends, B must auto-reply again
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

// A raw pipe end plays a (possibly malicious) peer.
func TestKeyChangeRejectedAfterVerify(t *testing.T) {
	sessConn, raw := net.Pipe()
	s := start(t, sessConn)
	t.Cleanup(func() { raw.Close() })

	der1, _ := identity.MarshalPublic(newKey(t).Public().(ed25519.PublicKey))
	if err := wire.WriteFrame(raw, wire.TypePubKey, der1); err != nil {
		t.Fatal(err)
	}
	// the session auto-replies; net.Pipe is unbuffered, so read it
	if typ, _, err := wire.ReadFrame(raw); err != nil || typ != wire.TypePubKey {
		t.Fatalf("expected PUBKEY auto-reply, got type %x err %v", typ, err)
	}
	waitFor[PeerKeyReceived](t, s)
	if err := s.ConfirmPeer(true); err != nil {
		t.Fatal(err)
	}
	before, _ := s.PeerFingerprint()

	der2, _ := identity.MarshalPublic(newKey(t).Public().(ed25519.PublicKey))
	if err := wire.WriteFrame(raw, wire.TypePubKey, der2); err != nil {
		t.Fatal(err)
	}
	if w := waitFor[Warning](t, s); !strings.Contains(w.Msg, "key change") {
		t.Fatalf("unexpected warning %q", w.Msg)
	}
	if after, _ := s.PeerFingerprint(); after != before {
		t.Fatal("verified peer key was replaced")
	}
	if s.State() != PeerVerified {
		t.Fatalf("state %s, want PEER-VERIFIED", s.State())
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
		t.Fatalf("state %s, want PLAINTEXT", s.State())
	}
}

func TestUnsupportedFrameWarns(t *testing.T) {
	sessConn, raw := net.Pipe()
	s := start(t, sessConn)
	t.Cleanup(func() { raw.Close() })

	if err := wire.WriteFrame(raw, wire.TypeKeyInit, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if w := waitFor[Warning](t, s); !strings.Contains(w.Msg, "not supported") {
		t.Fatalf("unexpected warning %q", w.Msg)
	}
}

func TestDisconnect(t *testing.T) {
	a, b := newPair(t)
	a.Close()
	if d := waitFor[Disconnected](t, b); d.Err != nil {
		t.Fatalf("B: Disconnected.Err = %v, want nil", d.Err)
	}
	if d := waitFor[Disconnected](t, a); d.Err != nil {
		t.Fatalf("A: Disconnected.Err = %v, want nil", d.Err)
	}
}
