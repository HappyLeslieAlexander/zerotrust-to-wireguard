package warp

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

// KeyPair holds a base64-encoded WireGuard X25519 key pair.
type KeyPair struct {
	PrivateKey string
	PublicKey  string
}

// GenerateKeyPair creates a fresh WireGuard X25519 key pair using Go's standard crypto/ecdh.
func GenerateKeyPair() (KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate X25519 key pair: %w", err)
	}
	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// KeyPairFromPrivateKey validates a base64-encoded 32-byte X25519 private key
// and derives its corresponding WireGuard public key.
func KeyPairFromPrivateKey(privB64 string) (KeyPair, error) {
	trimmed := strings.TrimSpace(privB64)
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return KeyPair{}, fmt.Errorf("decode private key base64: %w", err)
	}
	if len(raw) != 32 {
		return KeyPair{}, fmt.Errorf("invalid WireGuard private key length: got %d bytes, want 32", len(raw))
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return KeyPair{}, fmt.Errorf("parse X25519 private key: %w", err)
	}
	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}
