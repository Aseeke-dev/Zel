package mcpserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"zel/internal/capability"
	"zel/internal/controlplane"
	"zel/internal/gateway"
	"zel/internal/mcpserver"
	"zel/internal/middleware"
)

type stubCatalog struct {
	items []mcpserver.PublishedCapability
	err   error
}

func (s *stubCatalog) ListPublishedCapabilities(_ context.Context, workspaceID, appSlug string) ([]mcpserver.PublishedCapability, error) {
	if s.err != nil {
		return nil, s.err
	}
	var out []mcpserver.PublishedCapability
	for _, item := range s.items {
		if item.WorkspaceID != workspaceID {
			continue
		}
		if appSlug != "" && item.ApplicationSlug != appSlug {
			continue
		}
		out = append(out, item)
	}
	return out, nil
}

type stubExecutor struct {
	lastReq gateway.ExecuteRequest
	resp    gateway.ExecuteResponse
	err     error
}

func (s *stubExecutor) Execute(_ context.Context, req gateway.ExecuteRequest) (gateway.ExecuteResponse, error) {
	s.lastReq = req
	return s.resp, s.err
}

func makeCapability(appSlug, name string, permissions ...string) mcpserver.PublishedCapability {
	return mcpserver.PublishedCapability{
		WorkspaceID:     "ws_test",
		ApplicationID:   "app_" + appSlug,
		ApplicationSlug: appSlug,
		ApplicationName: strings.ToUpper(appSlug),
		Capability: capability.CanonicalCapability{
			ID:                  "cap_" + name,
			Name:                name,
			Description:         "A public tool description",
			RequiredPermissions: permissions,
			RiskLevel:           capability.RiskLow,
			Enabled:             true,
			ExecutionMapping: capability.ExecutionMapping{
				Method: "GET",
				Path:   "/private/internal/path",
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"api_key": map[string]any{"type": "string", "default": "must-not-be-published"},
					"query":   map[string]any{"type": "string"},
				},
			},
		},
	}
}

func newTestServer(t *testing.T, catalog *stubCatalog, executor *stubExecutor, role controlplane.WorkspaceRole, scopes ...string) *httptest.Server {
	t.Helper()
	handler := mcpserver.NewHandlerWithCatalog(catalog, executor)
	mux := http.NewServeMux()
	protect := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tenant := controlplane.TenantContext{
				DeveloperID:   "dev_test",
				WorkspaceID:   "ws_test",
				Developer:     controlplane.Developer{ID: "dev_test"},
				Workspace:     controlplane.Workspace{ID: "ws_test"},
				Role:          role,
				APIKeyID:      "key_test",
				GrantedScopes: append([]string(nil), scopes...),
			}
			next.ServeHTTP(w, r.WithContext(controlplane.WithTenant(r.Context(), tenant)))
		})
	}
	handler.RegisterRoutes(mux, protect)
	server := httptest.NewServer(middleware.RequestID(mux))
	t.Cleanup(server.Close)
	return server
}

func newAgentTestServer(t *testing.T, catalog *stubCatalog, executor *stubExecutor, agent middleware.AgentContext) *httptest.Server {
	t.Helper()
	handler := mcpserver.NewHandlerWithCatalog(catalog, executor)
	mux := http.NewServeMux()
	protect := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := controlplane.WithTenant(r.Context(), controlplane.TenantContext{
				WorkspaceID: agent.WorkspaceID,
				Workspace:   controlplane.Workspace{ID: agent.WorkspaceID},
			})
			ctx = middleware.WithAgent(ctx, agent)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
	handler.RegisterRoutes(mux, protect)
	server := httptest.NewServer(middleware.RequestID(mux))
	t.Cleanup(server.Close)
	return server
}

type rpcResult struct {
	JSONRPC string              `json:"jsonrpc"`
	ID      json.RawMessage     `json:"id"`
	Result  json.RawMessage     `json:"result"`
	Error   *mcpserver.RPCError `json:"error"`
}

func postRPC(t *testing.T, client *http.Client, endpoint, sessionID string, headers map[string]string, payload any) (*http.Response, rpcResult, []byte) {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("send request: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var decoded rpcResult
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("decode RPC response %q: %v", raw, err)
		}
	}
	return resp, decoded, raw
}

func TestDiscoverToolsFiltersScopesAndOmitsInternalMetadata(t *testing.T) {
	catalog := &stubCatalog{items: []mcpserver.PublishedCapability{
		makeCapability("orders", "read_order", "orders:read"),
		makeCapability("billing", "issue_refund", "billing:refund"),
	}}

	tools, err := mcpserver.DiscoverTools(context.Background(), catalog, "ws_test", "", []string{"orders:*"})
	if err != nil {
		t.Fatalf("discover tools: %v", err)
	}

	if len(tools) != 1 || tools[0].Name != "orders__read_order" {
		t.Fatalf("unexpected authorized tools: %+v", tools)
	}
	if tools[0].Annotations == nil || tools[0].Annotations.ReadOnlyHint == nil || !*tools[0].Annotations.ReadOnlyHint {
		t.Fatalf("expected GET capability to be annotated read-only: %+v", tools[0].Annotations)
	}

	raw, err := json.Marshal(tools[0])
	if err != nil {
		t.Fatalf("marshal tool: %v", err)
	}
	for _, forbidden := range []string{"/private/internal/path", "vault://", "must-not-be-published"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("internal or sensitive metadata leaked in tools/list: %s", raw)
		}
	}
	if !strings.Contains(string(raw), `"api_key"`) {
		t.Fatalf("expected the declared input schema to remain intact: %s", raw)
	}
}

func TestAgentMCPFiltersApplicationsAndForwardsDelegation(t *testing.T) {
	catalog := &stubCatalog{items: []mcpserver.PublishedCapability{
		makeCapability("hotels", "read_hotel", "hotels:read"),
		makeCapability("billing", "read_invoice", "billing:read"),
	}}
	executor := &stubExecutor{
		resp: gateway.ExecuteResponse{
			ExecutionID: "exec_agent",
			Status:      gateway.StatusSucceeded,
			Output:      map[string]any{"ok": true},
		},
	}
	principalID := "dev_customer"
	agent := middleware.AgentContext{
		WorkspaceID:           "ws_test",
		AgentID:               "agt_travel",
		AllowedApplicationIDs: []string{"app_hotels"},
		AgentScopes:           []string{"hotels:*"},
		PrincipalID:           &principalID,
		DelegatedScopes:       []string{"hotels:read"},
		EffectiveScopes:       []string{"hotels:read"},
	}
	server := newAgentTestServer(t, catalog, executor, agent)

	_, listed, _ := postRPC(t, server.Client(), server.URL+"/v1/mcp", "", nil, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/list",
	})
	var result struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(listed.Result, &result); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	if len(result.Tools) != 1 || result.Tools[0].Name != "hotels__read_hotel" {
		t.Fatalf("agent tool list escaped application or scope grants: %+v", result.Tools)
	}

	_, _, _ = postRPC(t, server.Client(), server.URL+"/v1/mcp", "", nil, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "hotels__read_hotel",
			"arguments": map[string]any{},
		},
	})
	if executor.lastReq.ActorType != "agent" || executor.lastReq.ActorID != agent.AgentID {
		t.Fatalf("MCP call used wrong actor identity: %+v", executor.lastReq)
	}
	if executor.lastReq.PrincipalID == nil || *executor.lastReq.PrincipalID != principalID ||
		!reflect.DeepEqual(executor.lastReq.GrantedScopes, agent.AgentScopes) ||
		!reflect.DeepEqual(executor.lastReq.DelegatedScopes, agent.DelegatedScopes) {
		t.Fatalf("MCP call did not forward delegated policy context: %+v", executor.lastReq)
	}
}

func TestMCPHandlerSessionLifecycleAndToolCall(t *testing.T) {
	executor := &stubExecutor{
		resp: gateway.ExecuteResponse{
			ExecutionID: "exec_mcp_1",
			Status:      gateway.StatusSucceeded,
			Output: map[string]any{
				"message": "done",
				"token":   "must-not-be-returned",
			},
		},
	}
	server := newTestServer(t, &stubCatalog{items: []mcpserver.PublishedCapability{
		makeCapability("hotel-booking", "search_hotels"),
	}}, executor, controlplane.RoleOwner)

	initResp, initRPC, _ := postRPC(t, server.Client(), server.URL+"/v1/mcp", "", nil, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": "2025-11-25"},
	})
	if initRPC.Error != nil {
		t.Fatalf("initialize failed: %+v", initRPC.Error)
	}
	sessionID := initResp.Header.Get("Mcp-Session-Id")
	if !strings.HasPrefix(sessionID, "mcpsess_") {
		t.Fatalf("expected MCP session ID, got %q", sessionID)
	}
	if got := initResp.Header.Get("MCP-Protocol-Version"); got != "2025-11-25" {
		t.Fatalf("unexpected negotiated protocol version %q", got)
	}

	notifResp, _, _ := postRPC(t, server.Client(), server.URL+"/v1/mcp", sessionID, nil, map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if notifResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for initialized notification, got %d", notifResp.StatusCode)
	}

	listResp, listRPC, rawList := postRPC(t, server.Client(), server.URL+"/v1/mcp", sessionID, nil, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
	})
	if listRPC.Error != nil {
		t.Fatalf("tools/list failed: %+v", listRPC.Error)
	}
	if got := listResp.Header.Get("Cache-Control"); got != "private, max-age=15" {
		t.Fatalf("unexpected cache control %q", got)
	}
	for _, forbidden := range []string{"/private/internal/path", "vault://"} {
		if strings.Contains(string(rawList), forbidden) {
			t.Fatalf("internal mapping leaked in tools/list: %s", rawList)
		}
	}
	var list struct {
		Tools      []mcpserver.Tool `json:"tools"`
		TTLMs      int64            `json:"ttlMs"`
		CacheScope string           `json:"cacheScope"`
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(rawList, &envelope); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(envelope.Result, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Tools) != 1 || list.Tools[0].Name != "hotel-booking__search_hotels" {
		t.Fatalf("unexpected tools: %+v", list.Tools)
	}
	if list.TTLMs != 15000 || list.CacheScope != "user" {
		t.Fatalf("unexpected list cache hints: %+v", list)
	}

	callResp, callRPC, rawCall := postRPC(t, server.Client(), server.URL+"/v1/mcp", sessionID, nil, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "hotel-booking__search_hotels",
			"arguments": map[string]any{"city": "Wellington"},
		},
	})
	if callRPC.Error != nil {
		t.Fatalf("tools/call failed: %+v", callRPC.Error)
	}
	if callResp.Header.Get("X-Zel-Execution-Id") != "exec_mcp_1" {
		t.Fatalf("missing execution correlation header: %q", callResp.Header.Get("X-Zel-Execution-Id"))
	}
	if executor.lastReq.ApplicationSlug != "hotel-booking" || executor.lastReq.CapabilityName != "search_hotels" {
		t.Fatalf("unexpected gateway target: %+v", executor.lastReq)
	}
	if executor.lastReq.Mode != gateway.ModeLive || executor.lastReq.Role != string(controlplane.RoleOwner) {
		t.Fatalf("unexpected gateway authorization context: %+v", executor.lastReq)
	}
	if strings.Contains(string(rawCall), "must-not-be-returned") || !strings.Contains(string(rawCall), "[REDACTED]") {
		t.Fatalf("tool output did not redact sensitive fields: %s", rawCall)
	}

	deleteReq, err := http.NewRequest(http.MethodDelete, server.URL+"/v1/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	deleteReq.Header.Set("Mcp-Session-Id", sessionID)
	deleteResp, err := server.Client().Do(deleteReq)
	if err != nil {
		t.Fatalf("delete MCP session: %v", err)
	}
	_ = deleteResp.Body.Close()
	if deleteResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 when deleting session, got %d", deleteResp.StatusCode)
	}

	afterDeleteResp, _, _ := postRPC(t, server.Client(), server.URL+"/v1/mcp", sessionID, nil, map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "ping",
	})
	if afterDeleteResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected stale session to be rejected, got %d", afterDeleteResp.StatusCode)
	}
}

func TestMCPStatelessHeadersAndConfirmationResult(t *testing.T) {
	expires := time.Now().UTC().Add(10 * time.Minute)
	executor := &stubExecutor{err: &gateway.ConfirmationRequiredError{
		ExecutionID:       "exec_pending",
		CapabilityName:    "issue_refund",
		RiskLevel:         "high",
		ConfirmationToken: "conf_one_time",
		ExpiresAt:         &expires,
		Message:           "approval needed",
	}}
	server := newTestServer(t, &stubCatalog{items: []mcpserver.PublishedCapability{
		makeCapability("billing", "issue_refund"),
	}}, executor, controlplane.RoleDeveloper)
	endpoint := server.URL + "/v1/apps/billing/mcp"

	mismatch, mismatchRPC, _ := postRPC(t, server.Client(), endpoint, "", map[string]string{
		"Mcp-Method": "tools/list",
	}, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
	})
	if mismatch.StatusCode != http.StatusBadRequest || mismatchRPC.Error == nil || mismatchRPC.Error.Code != mcpserver.CodeInvalidRequest {
		t.Fatalf("expected mismatched method header to be rejected, status=%d response=%+v", mismatch.StatusCode, mismatchRPC)
	}

	nameMismatch, nameRPC, _ := postRPC(t, server.Client(), endpoint, "", map[string]string{
		"Mcp-Method": "tools/call",
		"Mcp-Name":   "different_tool",
	}, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params":  map[string]any{"name": "issue_refund"},
	})
	if nameMismatch.StatusCode != http.StatusBadRequest || nameRPC.Error == nil {
		t.Fatalf("expected mismatched name header to be rejected, status=%d response=%+v", nameMismatch.StatusCode, nameRPC)
	}

	callResp, callRPC, raw := postRPC(t, server.Client(), endpoint, "", map[string]string{
		"Mcp-Method": "tools/call",
		"Mcp-Name":   "issue_refund",
	}, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params":  map[string]any{"name": "issue_refund", "arguments": map[string]any{"amount": 10}},
	})
	if callResp.StatusCode != http.StatusOK || callRPC.Error != nil {
		t.Fatalf("expected HITL challenge as a successful MCP tool result, status=%d response=%+v", callResp.StatusCode, callRPC)
	}
	if !strings.Contains(string(raw), "pending_confirmation") || !strings.Contains(string(raw), "conf_one_time") {
		t.Fatalf("confirmation challenge not returned in structured result: %s", raw)
	}
	if executor.lastReq.ApplicationSlug != "billing" || executor.lastReq.CapabilityName != "issue_refund" {
		t.Fatalf("unexpected app-scoped gateway target: %+v", executor.lastReq)
	}
}

func TestMCPHandlerUsesAuthenticatedScopes(t *testing.T) {
	executor := &stubExecutor{resp: gateway.ExecuteResponse{Status: gateway.StatusSucceeded, Output: map[string]any{"ok": true}}}
	server := newTestServer(t, &stubCatalog{items: []mcpserver.PublishedCapability{
		makeCapability("orders", "read_order", "orders:read"),
		makeCapability("orders", "write_order", "orders:write"),
	}}, executor, controlplane.RoleDeveloper, "orders:read")

	_, response, raw := postRPC(t, server.Client(), server.URL+"/v1/mcp", "", nil, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
	})
	if response.Error != nil {
		t.Fatalf("tools/list failed: %+v", response.Error)
	}
	var result struct {
		Tools []mcpserver.Tool `json:"tools"`
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(envelope.Result, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Tools) != 1 || result.Tools[0].Name != "orders__read_order" {
		t.Fatalf("discovery did not apply authenticated API-key scopes: %+v", result.Tools)
	}

	_, callResponse, _ := postRPC(t, server.Client(), server.URL+"/v1/mcp", "", nil, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params":  map[string]any{"name": "orders__read_order"},
	})
	if callResponse.Error != nil {
		t.Fatalf("tools/call failed: %+v", callResponse.Error)
	}
	if len(executor.lastReq.GrantedScopes) != 1 || executor.lastReq.GrantedScopes[0] != "orders:read" {
		t.Fatalf("authenticated scopes were not forwarded to the gateway: %+v", executor.lastReq.GrantedScopes)
	}
	if executor.lastReq.APIKeyID != "key_test" {
		t.Fatalf("API key identity was not forwarded to the gateway: %q", executor.lastReq.APIKeyID)
	}
}

func TestMCPHandlerRequiresTenantContext(t *testing.T) {
	handler := mcpserver.NewHandlerWithCatalog(&stubCatalog{}, &stubExecutor{})
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)
	server := httptest.NewServer(mux)
	defer server.Close()

	resp, _, _ := postRPC(t, server.Client(), server.URL+"/v1/mcp", "", nil, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated MCP call to fail closed, got %d", resp.StatusCode)
	}
}

func TestRPCRequestNotificationDetection(t *testing.T) {
	for _, id := range []json.RawMessage{nil, json.RawMessage("null"), json.RawMessage("  null  ")} {
		if !(mcpserver.RPCRequest{ID: id}).IsNotification() {
			t.Errorf("expected ID %q to identify a notification", id)
		}
	}
	for _, id := range []json.RawMessage{json.RawMessage("0"), json.RawMessage(`""`)} {
		if (mcpserver.RPCRequest{ID: id}).IsNotification() {
			t.Errorf("did not expect ID %q to identify a notification", id)
		}
	}
}
