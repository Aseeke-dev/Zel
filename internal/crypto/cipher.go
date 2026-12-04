package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	keyByteLength   = 32 // AES-256
	devFallbackSeed = "zel-dev-insecure-default-master-key"
)

var (
	ErrInvalidKeyLength = errors.New("encryption key must be exactly 32 bytes (64 hex chars or 44 base64 chars)")
	ErrMalformedPayload = errors.New("encrypted payload is malformed or truncated")
	ErrDecryptionFailed = errors.New("failed to decrypt payload: authentication tag mismatch")
)

// Cipher provides authenticated symmetric encryption using AES-256-GCM.
type Cipher struct {
	gcm cipher.AEAD
}

// NewCipherFromKey constructs a Cipher from a raw 32-byte master key.
func NewCipherFromKey(key []byte) (*Cipher, error) {
	if len(key) != keyByteLength {
		return nil, ErrInvalidKeyLength
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm mode: %w", err)
	}
	return &Cipher{gcm: gcm}, nil
}

// NewCipherFromEnv parses ZEL_ENCRYPTION_KEY from either a 64-character hex string
// or a 44-character base64 string. When rawKey is empty, it derives a deterministic
// development key so local environments work without extra configuration.
func NewCipherFromEnv(rawKey string) (*Cipher, error) {
	trimmed := strings.TrimSpace(rawKey)
	if trimmed == "" {
		sum := sha256.Sum256([]byte(devFallbackSeed))
		return NewCipherFromKey(sum[:])
	}

	if len(trimmed) == 64 {
		decoded, err := hex.DecodeString(trimmed)
		if err == nil && len(decoded) == keyByteLength {
			return NewCipherFromKey(decoded)
		}
	}

	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) == keyByteLength {
		return NewCipherFromKey(decoded)
	}

	return nil, ErrInvalidKeyLength
}

// NewCipherFromHex constructs a Cipher from a 64-character hexadecimal key.
func NewCipherFromHex(rawKey string) (*Cipher, error) {
	decoded, err := hex.DecodeString(strings.TrimSpace(rawKey))
	if err != nil || len(decoded) != keyByteLength {
		return nil, ErrInvalidKeyLength
	}
	return NewCipherFromKey(decoded)
}

// EncryptString encrypts plaintext with a fresh random 12-byte nonce and returns
// base64(nonce || ciphertext || tag).
func (c *Cipher) EncryptString(plaintext string) (string, error) {
	nonce := make([]byte, c.gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := c.gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptString decodes a base64 AES-256-GCM payload and verifies its authentication tag.
func (c *Cipher) DecryptString(encoded string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return "", fmt.Errorf("%w: invalid base64", ErrMalformedPayload)
	}
	nonceSize := c.gcm.NonceSize()
	if len(raw) < nonceSize+c.gcm.Overhead() {
		return "", ErrMalformedPayload
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	plaintext, err := c.gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", ErrDecryptionFailed
	}
	return string(plaintext), nil
}

// Encrypt provides a byte-oriented compatibility method for vault integrations.
func (c *Cipher) Encrypt(plaintext []byte) (string, error) {
	return c.EncryptString(string(plaintext))
}

// Decrypt provides a byte-oriented compatibility method for vault integrations.
func (c *Cipher) Decrypt(encoded string) ([]byte, error) {
	plaintext, err := c.DecryptString(encoded)
	if err != nil {
		return nil, err
	}
	return []byte(plaintext), nil
}
