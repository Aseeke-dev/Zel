package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

var (
	ErrInvalidEncryptionKey = errors.New("invalid encryption key")
	ErrDecryptionFailed     = errors.New("credential decryption failed")
)

// Cipher encrypts and decrypts credential payloads at rest using AES-256-GCM.
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher constructs an AES-256-GCM Cipher from a 32-byte raw key.
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("%w: expected 32-byte AES-256 key, got %d bytes", ErrInvalidEncryptionKey, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEncryptionKey, err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEncryptionKey, err)
	}
	return &Cipher{aead: aead}, nil
}

// NewCipherFromEnv parses a 32-byte key encoded as 64-char hex or standard/raw base64.
func NewCipherFromEnv(encoded string) (*Cipher, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: ZEL_ENCRYPTION_KEY is empty", ErrInvalidEncryptionKey)
	}

	if len(trimmed) == 64 {
		if raw, err := hex.DecodeString(trimmed); err == nil && len(raw) == 32 {
			return NewCipher(raw)
		}
	}
	if raw, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(raw) == 32 {
		return NewCipher(raw)
	}
	if raw, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil && len(raw) == 32 {
		return NewCipher(raw)
	}
	return nil, fmt.Errorf("%w: ZEL_ENCRYPTION_KEY must be a 32-byte key encoded as 64-character hex or base64", ErrInvalidEncryptionKey)
}

// Encrypt seals plaintext with a random 12-byte nonce and returns a versioned base64 string.
func (c *Cipher) Encrypt(plaintext []byte) (string, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed := c.aead.Seal(nonce, nonce, plaintext, nil)
	return "v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt verifies the authentication tag and recovers plaintext from a sealed string.
func (c *Cipher) Decrypt(ciphertext string) ([]byte, error) {
	trimmed := strings.TrimSpace(ciphertext)
	encoded, ok := strings.CutPrefix(trimmed, "v1:")
	if !ok {
		return nil, fmt.Errorf("%w: unsupported ciphertext envelope version", ErrDecryptionFailed)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 payload", ErrDecryptionFailed)
	}
	nonceSize := c.aead.NonceSize()
	if len(raw) < nonceSize+c.aead.Overhead() {
		return nil, fmt.Errorf("%w: truncated ciphertext", ErrDecryptionFailed)
	}
	nonce, payload := raw[:nonceSize], raw[nonceSize:]
	plaintext, err := c.aead.Open(nil, nonce, payload, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: authentication tag mismatch", ErrDecryptionFailed)
	}
	return plaintext, nil
}

// DecryptString verifies and decrypts a ciphertext envelope, returning plaintext as a string.
func (c *Cipher) DecryptString(ciphertext string) (string, error) {
	plaintext, err := c.Decrypt(ciphertext)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}
