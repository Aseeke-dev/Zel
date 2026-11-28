package crypto_test

import (
	"strings"
	"testing"

	"zel/internal/crypto"
)

func TestCipherRoundTripAndRandomNonces(t *testing.T) {
	c, err := crypto.NewCipherFromEnv("")
	if err != nil {
		t.Fatalf("expected default dev cipher to initialize, got %v", err)
	}

	secret := "gho_superSecretGitHubOAuthToken12345"
	enc1, err := c.EncryptString(secret)
	if err != nil {
		t.Fatalf("encrypt 1 failed: %v", err)
	}
	enc2, err := c.EncryptString(secret)
	if err != nil {
		t.Fatalf("encrypt 2 failed: %v", err)
	}

	if enc1 == enc2 {
		t.Fatalf("expected randomized nonces to produce distinct ciphertexts")
	}
	if strings.Contains(enc1, secret) {
		t.Fatalf("ciphertext must not contain plaintext secret")
	}

	dec1, err := c.DecryptString(enc1)
	if err != nil || dec1 != secret {
		t.Fatalf("expected decrypted value %q, got %q (err=%v)", secret, dec1, err)
	}
	dec2, err := c.DecryptString(enc2)
	if err != nil || dec2 != secret {
		t.Fatalf("expected decrypted value %q, got %q (err=%v)", secret, dec2, err)
	}
}

func TestCipherRejectsTamperingAndWrongKey(t *testing.T) {
	hexKeyA := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	hexKeyB := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	cipherA, err := crypto.NewCipherFromEnv(hexKeyA)
	if err != nil {
		t.Fatalf("init cipher A: %v", err)
	}
	cipherB, err := crypto.NewCipherFromEnv(hexKeyB)
	if err != nil {
		t.Fatalf("init cipher B: %v", err)
	}

	encrypted, err := cipherA.EncryptString("whsec_signing_key")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	// Decrypting with a different master key must fail GCM authentication.
	if _, err := cipherB.DecryptString(encrypted); err == nil {
		t.Fatalf("expected decryption with wrong key to fail")
	}

	// Tampering with ciphertext bytes must fail GCM authentication.
	tampered := encrypted[:len(encrypted)-2] + "AA"
	if _, err := cipherA.DecryptString(tampered); err == nil {
		t.Fatalf("expected tampered ciphertext to fail decryption")
	}

	// Invalid key lengths must be rejected at startup.
	if _, err := crypto.NewCipherFromEnv("too-short"); err == nil {
		t.Fatalf("expected invalid key length error")
	}
}
