package seal

import (
	"bytes"
	"errors"
	"testing"
)

func mustKey(t *testing.T) []byte {
	t.Helper()
	k, err := NewSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestBothSidesDeriveSameKEK(t *testing.T) {
	a, _ := NewEphemeral()
	b, _ := NewEphemeral()
	xA, xB := a.PublicKey().Bytes(), b.PublicKey().Bytes()

	ssA, err := a.ECDH(b.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	ssB, err := b.ECDH(a.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ssA, ssB) {
		t.Fatal("shared secrets differ")
	}
	kA, _ := DeriveKEK(ssA, xA, xB)
	kB, _ := DeriveKEK(ssB, xA, xB)
	if !bytes.Equal(kA, kB) || len(kA) != KeySize {
		t.Fatal("KEKs differ or wrong length")
	}
	swapped, _ := DeriveKEK(ssA, xB, xA)
	if bytes.Equal(kA, swapped) {
		t.Fatal("KEK does not depend on X_A/X_B order")
	}
}

func TestLowOrderPointRejected(t *testing.T) {
	priv, _ := NewEphemeral()
	pub, err := ParseX25519(make([]byte, 32)) // all-zero point
	if err == nil {
		_, err = priv.ECDH(pub)
	}
	if err == nil {
		t.Fatal("all-zero X25519 key accepted")
	}
	if _, err := ParseX25519(make([]byte, 31)); err == nil {
		t.Fatal("31-byte X25519 key accepted")
	}
}

func TestWrapUnwrap(t *testing.T) {
	kek, k := mustKey(t), mustKey(t)
	w, err := Wrap(kek, k)
	if err != nil || len(w) != WrappedSize {
		t.Fatalf("wrap: len %d err %v", len(w), err)
	}
	got, err := Unwrap(kek, w)
	if err != nil || !bytes.Equal(got, k) {
		t.Fatalf("unwrap failed: %v", err)
	}

	bad := append([]byte{}, w...)
	bad[5] ^= 0x01
	if _, err := Unwrap(kek, bad); !errors.Is(err, ErrAuth) {
		t.Fatalf("tampered W: got %v, want ErrAuth", err)
	}
	if _, err := Unwrap(mustKey(t), w); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong KEK: got %v, want ErrAuth", err)
	}
	if _, err := Unwrap(kek, w[:47]); err == nil {
		t.Fatal("short W accepted")
	}
}

func TestMessages(t *testing.T) {
	aead, _ := NewAEAD(mustKey(t))
	p0 := SealMessage(aead, DirA, 0, []byte("m0"))

	if m, err := OpenMessage(aead, DirA, 0, p0); err != nil || string(m) != "m0" {
		t.Fatalf("round trip: %q %v", m, err)
	}
	// replay: receiver already expects counter 1
	if _, err := OpenMessage(aead, DirA, 1, p0); !errors.Is(err, ErrCounter) {
		t.Fatalf("replay: got %v, want ErrCounter", err)
	}
	// reflection: A's message fed back to A as if from B
	if _, err := OpenMessage(aead, DirB, 0, p0); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong direction: got %v, want ErrAuth", err)
	}
	// bit flip in ciphertext
	bad := append([]byte{}, p0...)
	bad[len(bad)-1] ^= 0x01
	if _, err := OpenMessage(aead, DirA, 0, bad); !errors.Is(err, ErrAuth) {
		t.Fatalf("bit flip: got %v, want ErrAuth", err)
	}
	// attacker rewrites the counter field to the expected value
	p1 := SealMessage(aead, DirA, 1, []byte("m1"))
	forged := append([]byte{}, p1...)
	forged[CtrSize-1] = 0 // counter 1 -> 0
	if _, err := OpenMessage(aead, DirA, 0, forged); !errors.Is(err, ErrAuth) {
		t.Fatalf("forged counter: got %v, want ErrAuth", err)
	}
	if _, err := OpenMessage(aead, DirA, 0, []byte{1, 2, 3}); !errors.Is(err, ErrShort) {
		t.Fatalf("short: got %v, want ErrShort", err)
	}
}
