package warp

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

// KeyPair holds a base64-encoded WireGuard X25519 key pair.
type KeyPair struct {
	PrivateKey string
	PublicKey  string
}

// GenerateKeyPair creates a fresh WireGuard X25519 key pair using Go's standard crypto/ecdh,
// applying standard WireGuard / RFC 7748 private key clamping (matching `wg genkey`).
func GenerateKeyPair() (KeyPair, error) {
	var raw [32]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return KeyPair{}, fmt.Errorf("generate X25519 private key: %w", err)
	}
	raw[0] &= 248
	raw[31] = (raw[31] & 127) | 64

	priv, err := ecdh.X25519().NewPrivateKey(raw[:])
	if err != nil {
		return KeyPair{}, fmt.Errorf("parse generated X25519 key pair: %w", err)
	}
	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// KeyPairFromPrivateKey validates a base64-encoded 32-byte X25519 private key
// and derives its corresponding WireGuard public key without echoing the key in errors.
func KeyPairFromPrivateKey(privB64 string) (KeyPair, error) {
	trimmed := strings.TrimSpace(privB64)
	if trimmed == "" {
		return KeyPair{}, errors.New("WireGuard private key is empty")
	}
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f {
			return KeyPair{}, errors.New("invalid WireGuard private key: must not contain whitespace or control characters")
		}
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return KeyPair{}, fmt.Errorf("decode private key base64: %w", err)
	}
	if len(raw) != 32 {
		return KeyPair{}, fmt.Errorf("invalid WireGuard private key length: got %d bytes, want 32", len(raw))
	}
	var zero [32]byte
	if bytes.Equal(raw, zero[:]) {
		return KeyPair{}, errors.New("invalid WireGuard private key: all-zero key is not allowed")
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
