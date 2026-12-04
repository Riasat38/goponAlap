package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"
)

func pubOf(t *testing.T, priv ed25519.PrivateKey) ed25519.PublicKey {
	t.Helper()
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("Public() is not ed25519.PublicKey")
	}
	return pub
}

func TestLoadOrCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id.pem")

	priv1, created, err := LoadOrCreate(path)
	if err != nil || !created {
		t.Fatalf("first call: created=%v err=%v, want created=true", created, err)
	}
	priv2, created, err := LoadOrCreate(path)
	if err != nil || created {
		t.Fatalf("second call: created=%v err=%v, want created=false", created, err)
	}
	if !bytes.Equal(priv1, priv2) {
		t.Fatal("reloaded key differs from generated key")
	}
	fp1, _ := Fingerprint(pubOf(t, priv1))
	fp2, _ := Fingerprint(pubOf(t, priv2))
	if fp1 != fp2 {
		t.Fatal("fingerprint changed after reload")
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("key file mode %o, want 600", perm)
		}
	}
}

func TestCorruptFileNotOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id.pem")
	garbage := []byte("this is not a key")
	if err := os.WriteFile(path, garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreate(path); err == nil {
		t.Fatal("corrupt identity file accepted")
	}
	data, _ := os.ReadFile(path)
	if !bytes.Equal(data, garbage) {
		t.Fatal("corrupt identity file was overwritten")
	}
}

func TestLoadRejectsNonEd25519(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreate(path); err == nil {
		t.Fatal("ECDSA identity file accepted")
	}
}

func TestParsePeerPublic(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	der, err := MarshalPublic(pub)
	if err != nil {
		t.Fatal(err)
	}
	if len(der) != 44 {
		t.Fatalf("Ed25519 DER is %d bytes, want 44", len(der))
	}
	got, err := ParsePeerPublic(der)
	if err != nil || !bytes.Equal(got, pub) {
		t.Fatalf("valid Ed25519 key rejected: %v", err)
	}

	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)

	bad := map[string][]byte{
		"RSA":      rsaDER,
		"ECDSA":    ecDER,
		"garbage":  []byte("definitely not DER"),
		"empty":    {},
		"trailing": append(append([]byte{}, der...), 0x00),
	}
	for name, b := range bad {
		if _, err := ParsePeerPublic(b); err == nil {
			t.Errorf("%s: accepted, want rejection", name)
		}
	}
}

func TestFormatFingerprint(t *testing.T) {
	var fp [32]byte
	for i := range fp {
		fp[i] = byte(i)
	}
	want := "0001 0203 0405 0607 0809 0A0B 0C0D 0E0F " +
		"1011 1213 1415 1617 1819 1A1B 1C1D 1E1F"
	if got := FormatFingerprint(fp); got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	real, err := Fingerprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`^([0-9A-F]{4} ){15}[0-9A-F]{4}$`)
	if s := FormatFingerprint(real); !re.MatchString(s) {
		t.Fatalf("bad format: %q", s)
	}
}

func TestDifferentKeysDifferentFingerprints(t *testing.T) {
	a, _, _ := ed25519.GenerateKey(rand.Reader)
	b, _, _ := ed25519.GenerateKey(rand.Reader)
	fa, _ := Fingerprint(a)
	fb, _ := Fingerprint(b)
	if fa == fb {
		t.Fatal("two different keys gave the same fingerprint")
	}
}
