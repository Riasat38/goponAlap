// Package identity manages the long-term Ed25519 identity key:
// creating/loading it from disk, encoding the public key, parsing the
// peer's public key, and computing fingerprints.
package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

const pemType = "PRIVATE KEY" // PKCS#8

// LoadOrCreate loads the identity key from path. If the file does not
// exist, it generates a new Ed25519 key and saves it (created = true).
// An existing but broken file is an ERROR; it is never silently replaced,
// because replacing it would change the user's identity.
func LoadOrCreate(path string) (priv ed25519.PrivateKey, created bool, err error) {
	priv, err = load(path)
	if err == nil {
		return priv, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	priv, err = create(path)
	if err != nil {
		return nil, false, err
	}
	return priv, true, nil
}

func load(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err // os.ErrNotExist passes through unwrapped
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("identity: %s: no PEM block found", path)
	}
	if block.Type != pemType {
		return nil, fmt.Errorf("identity: %s: unexpected PEM type %q", path, block.Type)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("identity: %s: %v", path, err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("identity: %s: not an Ed25519 key (%T)", path, key)
	}
	return priv, nil
}

func create(path string) (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("identity: generate: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("identity: marshal: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der})

	// O_EXCL: fail if the file already exists -> an existing key is never overwritten.
	// 0600: owner read/write only (not enforced on Windows; see README).
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("identity: create %s: %v", path, err)
	}
	if _, err := f.Write(pemBytes); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("identity: write %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("identity: close %s: %v", path, err)
	}
	return priv, nil
}

// MarshalPublic returns the DER SubjectPublicKeyInfo encoding (44 bytes
// for Ed25519). This is what goes inside a PUBKEY frame.
func MarshalPublic(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("identity: invalid Ed25519 public key length")
	}
	return x509.MarshalPKIXPublicKey(pub)
}

// ParsePeerPublic parses a peer's DER public key and accepts ONLY Ed25519.
// It also requires the input to be the exact canonical encoding, so the
// bytes we fingerprint are exactly the bytes the peer's /fp hashes.
func ParsePeerPublic(der []byte) (ed25519.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(der) // also rejects trailing data
	if err != nil {
		return nil, fmt.Errorf("identity: parse peer key: %v", err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("identity: peer key is %T, want Ed25519", key)
	}
	canon, err := MarshalPublic(pub)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canon, der) {
		return nil, errors.New("identity: peer key is not canonically encoded")
	}
	return pub, nil
}

// Fingerprint = SHA-256(DER SubjectPublicKeyInfo).
func Fingerprint(pub ed25519.PublicKey) ([32]byte, error) {
	der, err := MarshalPublic(pub)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(der), nil
}

// FormatFingerprint renders 32 bytes as 16 groups of 4 uppercase hex chars:
// "A1B2 C3D4 ... 9F0E" (easy to read aloud and compare).
func FormatFingerprint(fp [32]byte) string {
	h := strings.ToUpper(hex.EncodeToString(fp[:])) // 64 chars
	var b strings.Builder
	for i := 0; i < len(h); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(h[i : i+4])
	}
	return b.String()
}
