package middleware_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"zel/internal/middleware"
)

type stubAgentAuthenticator struct {
	records map[string]middleware.AgentCredentialRecord
	grants  map[string][]string
}

func (s *stubAgentAuthenticator) LookupAgentByTokenHash(_ context.Context, hash string) (middleware.AgentCredentialRecord, error) {
	record, ok := s.records[hash]
	if !ok {
		return middleware.AgentCredentialRecord{}, middleware.ErrAgentTokenInvalid
	}
	return record, nil
}

func (s *stubAgentAuthenticator) ResolveDelegatedScopes(_ context.Context, _, _, principalID string) ([]string, error) {
	scopes, ok := s.grants[principalID]
	if !ok {
		return nil, middleware.ErrAgentDelegationNotGranted
	}
	return scopes, nil
}

func (*stubAgentAuthenticator) TouchAgentCredential(context.Context, string) error { return nil }

func TestAgentAuthenticationAndDelegation(t *testing.T) {
	validToken := "zel_agt_valid_credential"
	expiredToken := "zel_agt_expired_credential"
	revokedToken := "zel_agt_revoked_credential"
	suspendedToken := "zel_agt_suspended_credential"
	past := time.Now().UTC().Add(-time.Minute)
	revokedAt := time.Now().UTC()
	auth := &stubAgentAuthenticator{
		records: map[string]middleware.AgentCredentialRecord{
			middleware.HashAgentToken(validToken): {
				CredentialID:          "agk_valid",
				WorkspaceID:           "ws_test",
				AgentID:               "agt_test",
				AgentStatus:           "active",
				AllowedApplicationIDs: []string{"app_hotels"},
				AgentScopes:           []string{"hotels:*"},
			},
			middleware.HashAgentToken(expiredToken): {
				CredentialID: "agk_expired",
				WorkspaceID:  "ws_test",
				AgentID:      "agt_test",
				AgentStatus:  "active",
				ExpiresAt:    &past,
			},
			middleware.HashAgentToken(revokedToken): {
				CredentialID:  "agk_revoked",
				WorkspaceID:   "ws_test",
				AgentID:       "agt_test",
				AgentStatus:   "active",
				CredRevokedAt: &revokedAt,
			},
			middleware.HashAgentToken(suspendedToken): {
				CredentialID: "agk_suspended",
				WorkspaceID:  "ws_test",
				AgentID:      "agt_test",
				AgentStatus:  "suspended",
			},
		},
		grants: map[string][]string{"dev_customer": {"hotels:read", "billing:refund"}},
	}

	var captured middleware.AgentContext
	handler := middleware.AgentOrDeveloperAuth(auth, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ok bool
		captured, ok = middleware.AgentFromContext(r.Context())
		if !ok {
			t.Error("expected authenticated agent context")
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodPost, "/v1/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+validToken)
	req.Header.Set("X-Zel-Principal-Id", "dev_customer")
	req.Header.Set("X-Zel-Delegated-Scopes", "hotels:read")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("valid delegated agent request returned %d: %s", rec.Code, rec.Body.String())
	}
	if captured.AgentID != "agt_test" || captured.PrincipalID == nil || *captured.PrincipalID != "dev_customer" {
		t.Fatalf("unexpected agent context: %+v", captured)
	}
	if !reflect.DeepEqual(captured.DelegatedScopes, []string{"hotels:read"}) ||
		!reflect.DeepEqual(captured.EffectiveScopes, []string{"hotels:read"}) {
		t.Fatalf("request scope narrowing was not applied: %+v", captured)
	}

	cases := []struct {
		name   string
		token  string
		header map[string]string
		status int
	}{
		{name: "scope header requires principal", token: validToken, header: map[string]string{"X-Zel-Delegated-Scopes": "hotels:read"}, status: http.StatusBadRequest},
		{name: "ungranted principal", token: validToken, header: map[string]string{"X-Zel-Principal-Id": "dev_other"}, status: http.StatusForbidden},
		{name: "expired", token: expiredToken, status: http.StatusUnauthorized},
		{name: "revoked", token: revokedToken, status: http.StatusUnauthorized},
		{name: "suspended", token: suspendedToken, status: http.StatusForbidden},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/v1/mcp", nil)
			request.Header.Set("Authorization", "Bearer "+tt.token)
			for key, value := range tt.header {
				request.Header.Set(key, value)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tt.status {
				t.Fatalf("got status %d, want %d: %s", response.Code, tt.status, response.Body.String())
			}
		})
	}
}

func TestAgentAuthRejectsUnrecognizedToken(t *testing.T) {
	auth := &stubAgentAuthenticator{records: map[string]middleware.AgentCredentialRecord{}}
	handler := middleware.AgentOrDeveloperAuth(auth, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler should not be called for an unrecognized token")
	}))
	request := httptest.NewRequest(http.MethodPost, "/v1/mcp", nil)
	request.Header.Set("Authorization", "Bearer zel_agt_unknown")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("got status %d, want %d", response.Code, http.StatusUnauthorized)
	}
}
