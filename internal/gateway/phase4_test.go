package gateway_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zel/internal/capability"
	"zel/internal/gateway"
	"zel/internal/middleware"
)

func authedTestServer(t *testing.T, workspaceID, devID string, handler *gateway.Handler) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	wrapped := middleware.RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := middleware.WithTenant(r.Context(), middleware.TenantContext{
			Workspace: middleware.WorkspaceInfo{ID: workspaceID},
			Developer: middleware.DeveloperInfo{ID: devID},
		})
		mux.ServeHTTP(w, r.WithContext(ctx))
	}))

	srv := httptest.NewServer(wrapped)
	t.Cleanup(srv.Close)
	return srv
}

func TestHandler_ExecuteLimitsAndTenantIsolation(t *testing.T) {
	status200 := 200
	verID := "ver_http_1"
	rpm1 := 1

	target := gateway.ResolvedTarget{
		WorkspaceID:     "ws_alpha",
		ApplicationID:   "app_alpha",
		ApplicationName: "Alpha App",
		ApplicationSlug: "alpha-app",
		AppStatus:       "published",
		VersionID:       &verID,
		Mode:            gateway.ModeLive,
		Capability: capability.CanonicalCapability{
			ID:             "cap_alpha_1",
			Name:           "search_items",
			SourceProtocol: "rest",
			TimeoutMs:      5000,
			RateLimitRPM:   &rpm1,
			Enabled:        true,
		},
		Connection: gateway.ResolvedConnection{
			ID:          "conn_alpha",
			Protocol:    "rest",
			BaseURL:     "https://api.alpha.example.com",
			NetworkMode: "public",
		},
	}

	stub := &stubAdapter{
		resp: gateway.AdapterResult{
			Output:             map[string]any{"items": []string{"item-1"}},
			UpstreamStatusCode: &status200,
		},
	}
	router := gateway.NewRouter()
	router.RegisterProtocolAdapter(gateway.ProtocolREST, stub)
	repo := newMemRepo()
	engine := gateway.NewEngineWithDeps(&memResolver{target: target}, repo, gateway.NewExecutionLimiter(120), router)
	handler := gateway.NewHandler(engine)

	alphaSrv := authedTestServer(t, "ws_alpha", "dev_alpha", handler)

	// 1. Valid POST /v1/execute returns 200 OK and sets X-Zel-Execution-Id header.
	resp, err := http.Post(alphaSrv.URL+"/v1/execute", "application/json", strings.NewReader(`{"capability_id":"cap_alpha_1","arguments":{"q":"test"}}`))
	if err != nil {
		t.Fatalf("post execute: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}
	execID := resp.Header.Get("X-Zel-Execution-Id")
	if !strings.HasPrefix(execID, "exec_") {
		t.Fatalf("expected X-Zel-Execution-Id header with exec_ prefix, got %q", execID)
	}

	// 2. Second immediate call hits the 1 RPM limit -> 429 Too Many Requests with Retry-After header.
	resp2, err := http.Post(alphaSrv.URL+"/v1/execute", "application/json", strings.NewReader(`{"capability_id":"cap_alpha_1"}`))
	if err != nil {
		t.Fatalf("post execute 2: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests, got %d", resp2.StatusCode)
	}
	if resp2.Header.Get("Retry-After") == "" {
		t.Fatal("expected non-empty Retry-After header on 429 response")
	}

	// 3. Payload larger than 1 MiB returns 413 Request Entity Too Large.
	oversized := bytes.Repeat([]byte("a"), int(gateway.MaxExecuteBodyBytes)+512)
	resp3, err := http.Post(alphaSrv.URL+"/v1/execute", "application/json", bytes.NewReader(oversized))
	if err != nil {
		t.Fatalf("post oversized: %v", err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large, got %d", resp3.StatusCode)
	}

	// 4. GET /v1/executions lists workspace executions.
	listResp, err := http.Get(alphaSrv.URL + "/v1/executions")
	if err != nil {
		t.Fatalf("get executions: %v", err)
	}
	defer listResp.Body.Close()
	var listBody struct {
		Count int `json:"count"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&listBody); err != nil || listBody.Count < 2 {
		t.Fatalf("expected >= 2 executions in list, got %+v err=%v", listBody, err)
	}

	// 5. Cross-tenant isolation: ws_beta cannot inspect ws_alpha's execution ID.
	betaSrv := authedTestServer(t, "ws_beta", "dev_beta", handler)
	isoResp, err := http.Get(betaSrv.URL + "/v1/executions/" + execID)
	if err != nil {
		t.Fatalf("get cross-tenant execution: %v", err)
	}
	defer isoResp.Body.Close()
	if isoResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found for cross-tenant execution lookup, got %d", isoResp.StatusCode)
	}
}
