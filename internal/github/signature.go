package github

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const signaturePrefix = "sha256="

// ComputeGitHubSignature computes the "sha256=<hex>" HMAC digest for a raw webhook payload.
func ComputeGitHubSignature(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return signaturePrefix + hex.EncodeToString(mac.Sum(nil))
}

// VerifyGitHubSignature validates X-Hub-Signature-256 against raw payload bytes using constant-time comparison.
func VerifyGitHubSignature(secret string, payload []byte, signatureHeader string) bool {
	trimmed := strings.TrimSpace(signatureHeader)
	if secret == "" || !strings.HasPrefix(trimmed, signaturePrefix) {
		return false
	}
	expected := ComputeGitHubSignature(secret, payload)
	return hmac.Equal([]byte(trimmed), []byte(expected))
}
