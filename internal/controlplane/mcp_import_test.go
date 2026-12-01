package controlplane_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"zel/internal/netguard"
)

func TestMCPImportAndConnectionCheck(t *testing.T) {
	ts, pool := setupTestServerWithVault(t, netguard.Options{
		AllowHTTP:            true,
		AllowPrivateNetworks: true,
	})

	apiKey, _, _ := onboardTenant(t, ts, "mcp-owner@zel.dev", "MCP Owner", "mcp-ws")

	// 1. Create application
	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", apiKey, nil, map[string]string{
		"name":        "GitHub Enterprise MCP",
		"environment": "production",
	})
	appID := app["id"].(string)

	// 2. Store Bearer token in Credential Vault
	const validToken = "ghp_live_super_secret_mcp_token_7712"
	var acceptToken atomic.Value
	acceptToken.Store(validToken)

	_, credData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/credentials", apiKey, nil, map[string]any{
		"credential_type": "bearer",
		"secret": map[string]any{
			"token": validToken,
		},
	})
	credID := credData["id"].(string)

	// 3. Spin up a mock Streamable HTTP MCP server
	mcpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expected := "Bearer " + acceptToken.Load().(string)
		if r.Header.Get("Authorization") != expected {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("rejected token: " + r.Header.Get("Authorization")))
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "sess_cp_mcp_01")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"github-mcp","version":"1.4.0"}}}`, string(req.ID))
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[
				{"name":"list_pull_requests","description":"List open pull requests","inputSchema":{"type":"object","properties":{"repo":{"type":"string"}},"required":["repo"]}},
				{"name":"delete_branch","description":"Delete a remote Git branch","inputSchema":{"type":"object","properties":{"repo":{"type":"string"},"branch":{"type":"string"}},"required":["repo","branch"]}}
			]}}`, string(req.ID))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mcpServer.Close()

	// 4. Import MCP server via POST /v1/applications/{id}/import/mcp
	impResp, impData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/import/mcp", apiKey, nil, map[string]any{
		"server_url":    mcpServer.URL,
		"transport":     "streamable-http",
		"auth_type":     "bearer",
		"credential_id": credID,
	})
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from import/mcp, got %d: %v", impResp.StatusCode, impData)
	}
	if int(impData["imported_count"].(float64)) != 2 {
		t.Fatalf("expected 2 imported MCP tools, got %v", impData)
	}

	// Verify capabilities were persisted as disabled drafts
	_, capsData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/capabilities", apiKey, nil, nil)
	for _, rawCap := range capsData["capabilities"].([]any) {
		c := rawCap.(map[string]any)
		if c["enabled"] != false || c["status"] != "draft" || c["source_protocol"] != "mcp" {
			t.Fatalf("expected disabled draft MCP capability, got %v", c)
		}
	}

	// 5. Run healthy connection/check
	chkResp, chkData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/connection/check", apiKey, nil, nil)
	if chkResp.StatusCode != http.StatusOK || chkData["healthy"] != true || chkData["health_status"] != "healthy" {
		t.Fatalf("expected healthy connection check, got status=%d data=%v", chkResp.StatusCode, chkData)
	}

	// 6. Simulate upstream token rotation/revocation -> connection/check must report unhealthy WITHOUT leaking validToken
	acceptToken.Store("ghp_different_server_token")
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/applications/"+appID+"/connection/check", nil)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	failResp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("connection/check request failed: %v", err)
	}
	defer failResp.Body.Close()
	failBody, _ := io.ReadAll(failResp.Body)
	if bytes.Contains(failBody, []byte(validToken)) {
		t.Fatalf("raw vault token leaked in connection/check diagnostic: %s", string(failBody))
	}

	var failData map[string]any
	_ = json.Unmarshal(failBody, &failData)
	if failData["healthy"] != false || failData["health_status"] != "unhealthy" {
		t.Fatalf("expected unhealthy connection check result, got %v", failData)
	}

	// Also verify stored last_error in Postgres has zero trace of validToken
	var dbHealthStatus, dbLastError string
	if err := pool.QueryRow(t.Context(), `SELECT health_status, last_error FROM connections WHERE application_id = $1`, appID).Scan(&dbHealthStatus, &dbLastError); err != nil {
		t.Fatalf("query connection last_error: %v", err)
	}
	if dbHealthStatus != "unhealthy" || strings.Contains(dbLastError, validToken) || dbLastError == "" {
		t.Fatalf("unexpected or leaky connection health in database: status=%q last_error=%q (connection/check response: %v)", dbHealthStatus, dbLastError, failData)
	}
}

func TestMCPImportLegacySSEEndpoint(t *testing.T) {
	ts, _ := setupTestServerWithVault(t, netguard.Options{
		AllowHTTP:            true,
		AllowPrivateNetworks: true,
	})

	apiKey, _, _ := onboardTenant(t, ts, "sse-owner@zel.dev", "SSE Owner", "sse-ws")
	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", apiKey, nil, map[string]string{
		"name": "Legacy SSE MCP",
	})
	appID := app["id"].(string)

	var (
		mu       sync.Mutex
		sessions = make(map[string]chan string)
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		flusher := w.(http.Flusher)
		sessID := "legacy_cp_1"
		ch := make(chan string, 8)
		mu.Lock()
		sessions[sessID] = ch
		mu.Unlock()
		defer func() {
			mu.Lock()
			delete(sessions, sessID)
			mu.Unlock()
		}()

		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "event: endpoint\ndata: /messages?sessionId=%s\n\n", sessID)
		flusher.Flush()

		for {
			select {
			case <-r.Context().Done():
				return
			case msg := <-ch:
				_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
				flusher.Flush()
			}
		}
	})
	mux.HandleFunc("/messages", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ch := sessions[r.URL.Query().Get("sessionId")]
		mu.Unlock()
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			ch <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"sse-notes","version":"0.9.0"}}}`, string(req.ID))
		case "tools/list":
			ch <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"search_notes","description":"Search notes","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}}}]}}`, string(req.ID))
		}
		w.WriteHeader(http.StatusAccepted)
	})

	sseServer := httptest.NewServer(mux)
	defer sseServer.Close()

	impResp, impData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/import/mcp", apiKey, nil, map[string]any{
		"server_url": sseServer.URL + "/sse",
		"transport":  "sse",
	})
	if impResp.StatusCode != http.StatusOK || impData["transport"] != "sse" || int(impData["imported_count"].(float64)) != 1 {
		t.Fatalf("expected legacy SSE import to succeed, got status=%d data=%v", impResp.StatusCode, impData)
	}
}
