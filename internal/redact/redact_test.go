package redact_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"zel/internal/redact"
)

func TestString_ScrubsExplicitSecretsAndInlinePatterns(t *testing.T) {
	raw := `GET https://api.example.com/v1/hotels?api_key=sk_live_998877&city=Abuja failed: Authorization: Bearer eyJhbGci.secret.sig (key=sk_live_998877)`
	got := redact.String(raw, "sk_live_998877")

	if strings.Contains(got, "sk_live_998877") {
		t.Fatalf("expected explicit api_key to be redacted, got %q", got)
	}
	if strings.Contains(got, "eyJhbGci.secret.sig") {
		t.Fatalf("expected inline Bearer token to be redacted, got %q", got)
	}
	if !strings.Contains(got, "city=Abuja") {
		t.Fatalf("expected non-secret query param to remain intact, got %q", got)
	}
}

func TestHeaders_MasksSensitiveHeadersWithoutMutatingInput(t *testing.T) {
	orig := http.Header{
		"Authorization": []string{"Bearer super_secret_token"},
		"X-API-Key":     []string{"sk_live_12345"},
		"Cookie":        []string{"session=xyz"},
		"X-Trace-Info":  []string{"upstream-used-sk_live_12345"},
		"Content-Type":  []string{"application/json"},
	}

	sanitized := redact.Headers(orig, "sk_live_12345")

	if orig.Get("Authorization") != "Bearer super_secret_token" {
		t.Fatal("expected original header map not to be mutated")
	}
	for _, key := range []string{"Authorization", "X-Api-Key", "Cookie"} {
		if sanitized.Get(key) != redact.Placeholder {
			t.Fatalf("expected header %s to be %s, got %q", key, redact.Placeholder, sanitized.Get(key))
		}
	}
	if sanitized.Get("X-Trace-Info") != "upstream-used-[REDACTED]" {
		t.Fatalf("expected custom header secret substring to be scrubbed, got %q", sanitized.Get("X-Trace-Info"))
	}
	if sanitized.Get("Content-Type") != "application/json" {
		t.Fatalf("expected Content-Type to remain unchanged, got %q", sanitized.Get("Content-Type"))
	}
}

func TestJSON_MasksSensitiveKeysAndEmbeddedSecrets(t *testing.T) {
	payload := []byte(`{
		"status": "error",
		"api_key": "sk_live_abc",
		"nested": {
			"access_token": "tok_xyz",
			"refresh_token": "ref_xyz",
			"client_secret": "sec_xyz",
			"password": "hunter2",
			"detail": "Upstream rejected secret sk_live_abc on /oauth/token"
		},
		"items": [
			{"token": "item_tok_1", "name": "public_item"}
		]
	}`)

	scrubbedBytes := redact.JSON(payload, "sk_live_abc")
	scrubbedStr := string(scrubbedBytes)

	for _, forbidden := range []string{"sk_live_abc", "tok_xyz", "ref_xyz", "sec_xyz", "hunter2", "item_tok_1"} {
		if strings.Contains(scrubbedStr, forbidden) {
			t.Fatalf("expected secret %q to be redacted from JSON: %s", forbidden, scrubbedStr)
		}
	}

	var parsed map[string]any
	if err := json.Unmarshal(scrubbedBytes, &parsed); err != nil {
		t.Fatalf("unmarshal scrubbed json: %v", err)
	}
	if parsed["api_key"] != redact.Placeholder {
		t.Fatalf("expected api_key to equal %s, got %v", redact.Placeholder, parsed["api_key"])
	}
}
