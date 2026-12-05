package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zel/internal/controlplane"
)

type tenantTestStore struct {
	controlplane.Repository
	tenantControlplaneDeveloper controlplane.Developer
	tenantControlplaneWorkspace controlplane.Workspace
	tenantControlplaneMember    controlplane.WorkspaceMember
	tenantControlplaneAPIKey    controlplane.APIKey
}

func (s *tenantTestStore) OnboardDeveloper(_ context.Context, dev controlplane.Developer, ws controlplane.Workspace, member controlplane.WorkspaceMember, key controlplane.APIKey) error {
	s.tenantControlplaneDeveloper = dev
	s.tenantControlplaneWorkspace = ws
	s.tenantControlplaneMember = member
	s.tenantControlplaneAPIKey = key
	return nil
}

func (s *tenantTestStore) GetAPIKeyByHash(_ context.Context, hash string) (controlplane.APIKey, error) {
	if s.tenantControlplaneAPIKey.KeyHash != hash {
		return controlplane.APIKey{}, controlplane.ErrNotFound
	}
	return s.tenantControlplaneAPIKey, nil
}

func (s *tenantTestStore) GetDeveloperByID(_ context.Context, id string) (controlplane.Developer, error) {
	if s.tenantControlplaneDeveloper.ID != id {
		return controlplane.Developer{}, controlplane.ErrNotFound
	}
	return s.tenantControlplaneDeveloper, nil
}

func (s *tenantTestStore) GetWorkspaceByID(_ context.Context, id string) (controlplane.Workspace, error) {
	if s.tenantControlplaneWorkspace.ID != id {
		return controlplane.Workspace{}, controlplane.ErrNotFound
	}
	return s.tenantControlplaneWorkspace, nil
}

func (s *tenantTestStore) GetWorkspaceBySlug(_ context.Context, slug string) (controlplane.Workspace, error) {
	if s.tenantControlplaneWorkspace.Slug != slug {
		return controlplane.Workspace{}, controlplane.ErrNotFound
	}
	return s.tenantControlplaneWorkspace, nil
}

func (s *tenantTestStore) GetWorkspaceMembership(_ context.Context, workspaceID, developerID string) (controlplane.WorkspaceMember, error) {
	if s.tenantControlplaneMember.WorkspaceID != workspaceID || s.tenantControlplaneMember.DeveloperID != developerID {
		return controlplane.WorkspaceMember{}, controlplane.ErrNotFound
	}
	return s.tenantControlplaneMember, nil
}

func registerTestTenant(t *testing.T) (*controlplane.Service, string, string) {
	t.Helper()
	store := &tenantTestStore{}
	svc := controlplane.NewService(store)
	out, err := svc.OnboardDeveloper(context.Background(), controlplane.OnboardInput{
		Email:         "middleware-test@zel.dev",
		Name:          "Middleware Test",
		WorkspaceSlug: "middleware-test",
	})
	if err != nil {
		t.Fatalf("register test tenant: %v", err)
	}
	return svc, out.APIKey, out.Workspace.ID
}

func decodeMiddlewareError(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode middleware error: %v (body=%q)", err, rr.Body.String())
	}
	return body
}

func TestRequestIDPreservesOrGeneratesRequestID(t *testing.T) {
	t.Run("preserves caller request ID", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.Header.Set("X-Request-ID", "  req-custom  ")
		rr := httptest.NewRecorder()

		RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("X-Request-ID"); got != "req-custom" {
				t.Errorf("handler request ID = %q, want req-custom", got)
			}
			w.WriteHeader(http.StatusNoContent)
		})).ServeHTTP(rr, req)

		if got := rr.Header().Get("X-Request-ID"); got != "req-custom" {
			t.Errorf("response request ID = %q, want req-custom", got)
		}
	})

	t.Run("generates request ID when missing", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		rr := httptest.NewRecorder()

		RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("X-Request-ID"); !strings.HasPrefix(got, "req_") {
				t.Errorf("generated request ID = %q", got)
			}
		})).ServeHTTP(rr, req)

		if got := rr.Header().Get("X-Request-ID"); !strings.HasPrefix(got, "req_") {
			t.Errorf("response request ID = %q", got)
		}
	})
}

func TestExtractBearerToken(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   string
	}{
		{name: "valid", header: "Bearer zel_live_test", want: "zel_live_test"},
		{name: "case insensitive scheme", header: "bEaReR   zel_live_test", want: "zel_live_test"},
		{name: "missing scheme", header: "zel_live_test", want: ""},
		{name: "wrong scheme", header: "Basic zel_live_test", want: ""},
		{name: "missing token", header: "Bearer", want: ""},
		{name: "empty", header: "  ", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := extractBearerToken(tt.header); got != tt.want {
				t.Errorf("extractBearerToken(%q) = %q, want %q", tt.header, got, tt.want)
			}
		})
	}
}

func TestExtractSubdomainSlug(t *testing.T) {
	tests := []struct {
		host string
		want string
	}{
		{host: "acme.api.zel.dev", want: "acme"},
		{host: "acme.api.zel.dev:8443", want: "acme"},
		{host: "acme.localhost", want: "acme"},
		{host: "acme.localhost:8080", want: "acme"},
		{host: "api.zel.dev", want: ""},
		{host: "www.zel.dev", want: ""},
		{host: "localhost", want: ""},
		{host: "127.0.0.1:8080", want: ""},
		{host: "zel.dev", want: ""},
		{host: "", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			if got := extractSubdomainSlug(tt.host); got != tt.want {
				t.Errorf("extractSubdomainSlug(%q) = %q, want %q", tt.host, got, tt.want)
			}
		})
	}
}

func TestTenantAuth(t *testing.T) {
	svc, apiKey, workspaceID := registerTestTenant(t)
	handler := TenantAuth(svc)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tc, ok := controlplane.TenantFromContext(r.Context())
		if !ok {
			t.Error("tenant context was not attached")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if tc.WorkspaceID != workspaceID {
			t.Errorf("tenant workspace ID = %q, want %q", tc.WorkspaceID, workspaceID)
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	t.Run("missing authorization", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
		req.Header.Set("X-Request-ID", "req-missing")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)

		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rr.Code)
		}
		body := decodeMiddlewareError(t, rr)
		errObj := body["error"].(map[string]any)
		if errObj["code"] != "unauthorized" || errObj["request_id"] != "req-missing" {
			t.Errorf("unexpected error body: %v", body)
		}
	})

	t.Run("malformed authorization", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
		req.Header.Set("Authorization", "Token "+apiKey)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rr.Code)
		}
	})

	t.Run("invalid API key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
		req.Header.Set("Authorization", "Bearer invalid-key")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rr.Code)
		}
	})

	t.Run("valid API key attaches tenant", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
		req.Header.Set("Authorization", "Bearer "+apiKey)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rr.Code)
		}
	})

	t.Run("X-Workspace-ID selects tenant", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
		req.Header.Set("Authorization", "Bearer "+apiKey)
		req.Header.Set("X-Workspace-ID", workspaceID)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rr.Code)
		}
	})

	t.Run("unknown workspace ID", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
		req.Header.Set("Authorization", "Bearer "+apiKey)
		req.Header.Set("X-Workspace-ID", "ws_unknown")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rr.Code)
		}
	})

	t.Run("subdomain selects tenant", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://middleware-test.api.zel.dev/v1/me", nil)
		req.Header.Set("Authorization", "Bearer "+apiKey)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rr.Code)
		}
	})

	t.Run("path workspace ID selects tenant", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/workspaces/"+workspaceID+"/applications", nil)
		req.Header.Set("Authorization", "Bearer "+apiKey)
		req.SetPathValue("workspace_id", workspaceID)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", rr.Code)
		}
	})
}

func TestTenantRateLimiter(t *testing.T) {
	t.Run("rejects requests without tenant context", func(t *testing.T) {
		trl := NewTenantRateLimiter()
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.Header.Set("X-Request-ID", "req-rate")
		rr := httptest.NewRecorder()

		trl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("downstream handler should not run")
		})).ServeHTTP(rr, req)

		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rr.Code)
		}
	})

	t.Run("allows tenant burst then returns retry header", func(t *testing.T) {
		trl := NewTenantRateLimiter()
		tc := controlplane.TenantContext{
			WorkspaceID: "ws_limit_test",
			Quotas: controlplane.TenantQuotas{
				RequestsPerSec: 0,
				BurstSize:      1,
			},
		}
		handler := trl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		first := httptest.NewRequest(http.MethodGet, "/test", nil)
		first = first.WithContext(controlplane.WithTenant(first.Context(), tc))
		firstRR := httptest.NewRecorder()
		handler.ServeHTTP(firstRR, first)
		if firstRR.Code != http.StatusOK {
			t.Fatalf("first request status = %d, want 200", firstRR.Code)
		}

		second := httptest.NewRequest(http.MethodGet, "/test", nil)
		second = second.WithContext(controlplane.WithTenant(second.Context(), tc))
		secondRR := httptest.NewRecorder()
		handler.ServeHTTP(secondRR, second)
		if secondRR.Code != http.StatusTooManyRequests {
			t.Fatalf("second request status = %d, want 429", secondRR.Code)
		}
		if got := secondRR.Header().Get("Retry-After"); got != "1" {
			t.Errorf("Retry-After = %q, want 1", got)
		}
	})

	t.Run("eviction resets tenant limiter", func(t *testing.T) {
		trl := NewTenantRateLimiter()
		tc := controlplane.TenantContext{
			WorkspaceID: "ws_evict_test",
			Quotas: controlplane.TenantQuotas{
				RequestsPerSec: 0,
				BurstSize:      1,
			},
		}
		handler := trl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		for i := 0; i < 2; i++ {
			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			req = req.WithContext(controlplane.WithTenant(req.Context(), tc))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if i == 0 && rr.Code != http.StatusOK {
				t.Fatalf("first request status = %d, want 200", rr.Code)
			}
			if i == 1 && rr.Code != http.StatusTooManyRequests {
				t.Fatalf("limited request status = %d, want 429", rr.Code)
			}
		}

		trl.EvictTenant(tc.WorkspaceID)

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req = req.WithContext(controlplane.WithTenant(req.Context(), tc))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("request after eviction status = %d, want 200", rr.Code)
		}
	})

	t.Run("tenants have independent buckets", func(t *testing.T) {
		trl := NewTenantRateLimiter()
		tenantA := controlplane.TenantContext{
			WorkspaceID: "ws_a",
			Quotas:      controlplane.TenantQuotas{RequestsPerSec: 0, BurstSize: 1},
		}
		tenantB := controlplane.TenantContext{
			WorkspaceID: "ws_b",
			Quotas:      controlplane.TenantQuotas{RequestsPerSec: 0, BurstSize: 1},
		}
		handler := trl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		makeRequest := func(tc controlplane.TenantContext) int {
			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			req = req.WithContext(controlplane.WithTenant(req.Context(), tc))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			return rr.Code
		}

		if got := makeRequest(tenantA); got != http.StatusOK {
			t.Fatalf("tenant A first request status = %d, want 200", got)
		}
		if got := makeRequest(tenantA); got != http.StatusTooManyRequests {
			t.Fatalf("tenant A limited request status = %d, want 429", got)
		}
		if got := makeRequest(tenantB); got != http.StatusOK {
			t.Fatalf("tenant B first request status = %d, want 200", got)
		}
	})
}
