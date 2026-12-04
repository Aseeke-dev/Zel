package gateway_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"zel/internal/gateway"
	"zel/internal/vault"
)

func TestAuthInjector_AllP0Modes(t *testing.T) {
	ctx := context.Background()
	inj := gateway.NewAuthInjector()

	// 1. API Key in custom header
	reqHeader, _ := http.NewRequest(http.MethodGet, "https://api.example.com/hotels", nil)
	secrets, err := inj.InjectRequest(ctx, reqHeader, gateway.ResolvedConnection{
		AuthType:   "api_key",
		AuthConfig: map[string]any{"in": "header", "header_name": "X-Hotel-Key"},
	}, vault.DecryptedCredential{
		Payload: vault.SecretPayload{APIKey: "sk_live_header_123"},
	})
	if err != nil {
		t.Fatalf("api_key header inject: %v", err)
	}
	if reqHeader.Header.Get("X-Hotel-Key") != "sk_live_header_123" || len(secrets) != 1 {
		t.Fatalf("unexpected header injection: header=%q secrets=%v", reqHeader.Header.Get("X-Hotel-Key"), secrets)
	}

	// 2. API Key in query parameter
	reqQuery, _ := http.NewRequest(http.MethodGet, "https://api.example.com/hotels?city=Abuja", nil)
	_, err = inj.InjectRequest(ctx, reqQuery, gateway.ResolvedConnection{
		AuthType:   "api_key",
		AuthConfig: map[string]any{"in": "query", "query_param": "apiKey"},
	}, vault.DecryptedCredential{
		Payload: vault.SecretPayload{APIKey: "sk_live_query_456"},
	})
	if err != nil {
		t.Fatalf("api_key query inject: %v", err)
	}
	if reqQuery.URL.Query().Get("apiKey") != "sk_live_query_456" || reqQuery.URL.Query().Get("city") != "Abuja" {
		t.Fatalf("unexpected query params: %s", reqQuery.URL.RawQuery)
	}

	// 3. Bearer token
	reqBearer, _ := http.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", nil)
	_, err = inj.InjectRequest(ctx, reqBearer, gateway.ResolvedConnection{
		AuthType: "bearer",
	}, vault.DecryptedCredential{
		Payload: vault.SecretPayload{Token: "tok_live_bearer_789"},
	})
	if err != nil {
		t.Fatalf("bearer inject: %v", err)
	}
	if reqBearer.Header.Get("Authorization") != "Bearer tok_live_bearer_789" {
		t.Fatalf("unexpected bearer header: %q", reqBearer.Header.Get("Authorization"))
	}

	// 4. Basic auth
	reqBasic, _ := http.NewRequest(http.MethodGet, "https://api.example.com/v1/users", nil)
	_, err = inj.InjectRequest(ctx, reqBasic, gateway.ResolvedConnection{
		AuthType: "basic",
	}, vault.DecryptedCredential{
		Payload: vault.SecretPayload{Username: "svc_user", Password: "svc_password"},
	})
	if err != nil {
		t.Fatalf("basic inject: %v", err)
	}
	expectedBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("svc_user:svc_password"))
	if reqBasic.Header.Get("Authorization") != expectedBasic {
		t.Fatalf("unexpected basic header: %q", reqBasic.Header.Get("Authorization"))
	}
}

func TestAuthInjector_OAuth2ClientCredentialsExchangeAndCache(t *testing.T) {
	ctx := context.Background()
	var tokenCalls atomic.Int32

	oauthServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		if err := r.ParseForm(); err != nil {
			t.Fatalf("parse oauth form: %v", err)
		}
		if r.Form.Get("grant_type") != "client_credentials" ||
			r.Form.Get("client_id") != "zel_client_1" ||
			r.Form.Get("client_secret") != "zel_secret_xyz" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client","client_secret":"zel_secret_xyz"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "oauth_access_tok_live_001",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	defer oauthServer.Close()

	inj := gateway.NewAuthInjectorWithClient(oauthServer.Client(), func(_ context.Context, _ string) error {
		return nil // Bypass public DNS check for local httptest TLS server
	})

	conn := gateway.ResolvedConnection{
		AuthType:   "oauth2",
		AuthConfig: map[string]any{"token_url": oauthServer.URL + "/oauth/token", "scopes": []string{"hotels:read"}},
	}
	cred := vault.DecryptedCredential{
		ID:          "cred_oauth_1",
		WorkspaceID: "ws_oauth_1",
		Payload: vault.SecretPayload{
			ClientID:     "zel_client_1",
			ClientSecret: "zel_secret_xyz",
		},
	}

	// First request exchanges client credentials for an access token.
	req1, _ := http.NewRequest(http.MethodGet, "https://api.example.com/hotels", nil)
	secrets1, err := inj.InjectRequest(ctx, req1, conn, cred)
	if err != nil {
		t.Fatalf("first oauth2 inject: %v", err)
	}
	if req1.Header.Get("Authorization") != "Bearer oauth_access_tok_live_001" {
		t.Fatalf("unexpected oauth2 Authorization header: %q", req1.Header.Get("Authorization"))
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("expected 1 token exchange call, got %d", tokenCalls.Load())
	}
	// Ensure both client_secret and the exchanged access_token are returned in active secrets for redaction.
	joined := strings.Join(secrets1, ",")
	if !strings.Contains(joined, "zel_secret_xyz") || !strings.Contains(joined, "oauth_access_tok_live_001") {
		t.Fatalf("expected active secrets to include client_secret and exchanged access_token, got %v", secrets1)
	}

	// Second request reuses cached OAuth2 access token without hitting the token endpoint again.
	req2, _ := http.NewRequest(http.MethodGet, "https://api.example.com/hotels", nil)
	if _, err := inj.InjectRequest(ctx, req2, conn, cred); err != nil {
		t.Fatalf("second oauth2 inject: %v", err)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("expected cached token reuse (1 exchange call), got %d", tokenCalls.Load())
	}

	// If the upstream returns an error echoing client_secret, the error message is scrubbed.
	badCred := cred
	badCred.Payload.ClientSecret = "wrong_secret_999"
	req3, _ := http.NewRequest(http.MethodGet, "https://api.example.com/hotels", nil)
	_, err = inj.InjectRequest(ctx, req3, conn, badCred)
	if err == nil {
		t.Fatal("expected error for invalid client_secret")
	}
	if strings.Contains(err.Error(), "wrong_secret_999") || strings.Contains(err.Error(), "zel_secret_xyz") {
		t.Fatalf("expected error message to redact client secrets, got %q", err.Error())
	}
}
