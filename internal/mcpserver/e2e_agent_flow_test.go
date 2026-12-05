package mcpserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	adaptermcp "zel/internal/adapter/mcp"
	adapterrest "zel/internal/adapter/rest"
	"zel/internal/controlplane"
	"zel/internal/crypto"
	"zel/internal/gateway"
	"zel/internal/mcpserver"
	"zel/internal/middleware"
	"zel/internal/policy"
	"zel/internal/vault"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestE2E_FullAgentJourneyRESTMCPHITLAndAudit(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping E2E agent integration test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	defer pool.Close()

	_, err = pool.Exec(ctx, `TRUNCATE TABLE
		audit_events, executions, application_versions,
		application_members, agent_delegations, agent_credentials, agent_clients,
		capabilities, connections, credentials, applications, api_keys,
		workspace_members, workspaces, developers
		CASCADE`)
	if err != nil {
		t.Fatalf("truncate E2E test database: %v", err)
	}

	restUpstreamSecret := "sk_live_e2e_hotels_secret_7711"
	mcpUpstreamSecret := "tok_live_e2e_crm_secret_8822"

	// 1. Live upstream REST backend (Hotel Search + High-Risk Booking).
	restBackend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != restUpstreamSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/hotels":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"city":   r.URL.Query().Get("city"),
				"hotels": []string{"Eko Hotels Lagos", "Transcorp Hilton Abuja"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/bookings":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"booking_ref": "BK-E2E-2026",
				"status":      "confirmed",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer restBackend.Close()

	// 2. Live upstream Streamable HTTP MCP server (CRM Lookup).
	mcpBackend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+mcpUpstreamSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var req struct {
			ID     any            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "upstream_mcp_sess_1")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"protocolVersion": "2025-03-26"},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/call":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": fmt.Sprintf("VIP tier verified for %v", req.Params["arguments"].(map[string]any)["email"])},
					},
				},
			})
		}
	}))
	defer mcpBackend.Close()

	// 3. Boot full Zel Control Plane + Data Plane stack.
	cipher, _ := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	vaultSvc := vault.NewService(pool, cipher)
	cpSvc := controlplane.NewService(pool)

	onboard, err := cpSvc.OnboardDeveloper(ctx, controlplane.OnboardInput{
		Email:         fmt.Sprintf("e2e-%d@zel.dev", time.Now().UnixNano()),
		Name:          "E2E Lead",
		WorkspaceName: "E2E Workspace",
	})
	if err != nil {
		t.Fatalf("onboard developer: %v", err)
	}
	wsID := onboard.Workspace.ID
	devID := onboard.Developer.ID

	// Register and publish REST Hotel app + MCP CRM app.
	hotelApp, _ := cpSvc.CreateApplication(ctx, wsID, devID, controlplane.CreateApplicationInput{
		Name: "Hotel Service",
		Slug: fmt.Sprintf("hotels-%d", time.Now().UnixNano()),
	})
	hotelCred, _ := vaultSvc.StoreCredential(ctx, wsID, hotelApp.ID, vault.StoreInput{
		CredentialType: vault.TypeAPIKey,
		Payload:        vault.SecretPayload{APIKey: restUpstreamSecret},
	})
	_, _ = cpSvc.UpsertConnection(ctx, wsID, hotelApp.ID, devID, controlplane.UpsertConnectionInput{
		Protocol:     "rest",
		BaseURL:      restBackend.URL,
		AuthType:     "api_key",
		CredentialID: &hotelCred.ID,
	})

	now := time.Now().UTC()
	searchCapID := fmt.Sprintf("cap_search_%d", now.UnixNano())
	bookCapID := fmt.Sprintf("cap_book_%d", now.UnixNano())
	_, err = pool.Exec(ctx, `
		INSERT INTO capabilities (
			id, workspace_id, application_id, name, description, source_protocol,
			execution_mapping, input_schema, required_permissions, risk_level,
			confirmation_required, timeout_ms, enabled, status, created_at, updated_at
		) VALUES
		($1, $2, $3, 'search_hotels', 'Search hotels by city', 'rest',
		 '{"method":"GET","path":"/v1/hotels","parameters":[{"name":"city","in":"query","required":true}]}'::jsonb,
		 '{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}'::jsonb,
		 '["hotels:read"]'::jsonb, 'low', FALSE, 5000, TRUE, 'approved', $4, $4),
		($5, $2, $3, 'book_hotel', 'Confirm paid hotel reservation', 'rest',
		 '{"method":"POST","path":"/v1/bookings"}'::jsonb,
		 '{"type":"object","properties":{"hotel":{"type":"string"}},"required":["hotel"]}'::jsonb,
		 '["hotels:book"]'::jsonb, 'high', TRUE, 5000, TRUE, 'approved', $4, $4)
	`, searchCapID, wsID, hotelApp.ID, now, bookCapID)
	if err != nil {
		t.Fatalf("insert rest capabilities: %v", err)
	}
	if _, err := cpSvc.PublishApplication(ctx, wsID, devID, hotelApp.ID); err != nil {
		t.Fatalf("publish hotel application: %v", err)
	}

	crmApp, _ := cpSvc.CreateApplication(ctx, wsID, devID, controlplane.CreateApplicationInput{
		Name: "CRM MCP",
		Slug: fmt.Sprintf("crm-%d", time.Now().UnixNano()),
	})
	crmCred, _ := vaultSvc.StoreCredential(ctx, wsID, crmApp.ID, vault.StoreInput{
		CredentialType: vault.TypeBearer,
		Payload:        vault.SecretPayload{Token: mcpUpstreamSecret},
	})
	_, _ = cpSvc.UpsertConnection(ctx, wsID, crmApp.ID, devID, controlplane.UpsertConnectionInput{
		Protocol:     "mcp",
		Transport:    "streamable_http",
		BaseURL:      mcpBackend.URL + "/mcp",
		AuthType:     "bearer",
		CredentialID: &crmCred.ID,
	})
	crmCapID := fmt.Sprintf("cap_crm_%d", now.UnixNano())
	_, err = pool.Exec(ctx, `
		INSERT INTO capabilities (
			id, workspace_id, application_id, name, description, source_protocol,
			execution_mapping, input_schema, required_permissions, risk_level,
			confirmation_required, timeout_ms, enabled, status, created_at, updated_at
		) VALUES (
			$1, $2, $3, 'lookup_vip', 'Check VIP membership', 'mcp',
			'{"mcp_tool_name":"lookup_vip"}'::jsonb,
			'{"type":"object","properties":{"email":{"type":"string","format":"email"}},"required":["email"]}'::jsonb,
			'["crm:read"]'::jsonb, 'low', FALSE, 5000, TRUE, 'approved', $4, $4
		)
	`, crmCapID, wsID, crmApp.ID, now)
	if err != nil {
		t.Fatalf("insert mcp capability: %v", err)
	}
	if _, err := cpSvc.PublishApplication(ctx, wsID, devID, crmApp.ID); err != nil {
		t.Fatalf("publish CRM application: %v", err)
	}

	// Create Agent Client & mint `zel_agt_...` credential.
	agent, mintedCred, err := cpSvc.CreateAgent(ctx, wsID, devID, controlplane.CreateAgentInput{
		Name:                  "Travel Concierge Agent",
		AllowedApplicationIDs: []string{hotelApp.ID, crmApp.ID},
		Scopes:                []string{"hotels:read", "hotels:book", "crm:read"},
		InitialCredential:     true,
	})
	if err != nil || mintedCred == nil {
		t.Fatalf("create agent: %v", err)
	}
	if _, err := cpSvc.CreateAgentDelegation(ctx, wsID, devID, agent.ID, controlplane.CreateAgentDelegationInput{
		PrincipalID: devID,
		Scopes:      []string{"hotels:read", "hotels:book", "crm:read"},
	}); err != nil {
		t.Fatalf("create agent delegation: %v", err)
	}

	// Build unified HTTP server supporting both developer and agent bearer tokens.
	sharedTLSClient := restBackend.Client()
	sharedTLSClient.Transport = &multiTLSRoundTripper{
		servers: map[string]*httptest.Server{
			restBackend.Listener.Addr().String(): restBackend,
			mcpBackend.Listener.Addr().String():  mcpBackend,
		},
	}

	authInj := gateway.NewAuthInjectorWithClient(sharedTLSClient, func(_ context.Context, _ string) error { return nil })
	router := gateway.NewRouter()
	router.RegisterProtocolAdapter(gateway.ProtocolREST, adapterrest.NewAdapterWithClient(sharedTLSClient, authInj, func(_ context.Context, _ string) error { return nil }))
	router.RegisterProtocolAdapter(gateway.ProtocolMCP, adaptermcp.NewExecutorWithClient(sharedTLSClient, authInj, func(_ context.Context, _ string) error { return nil }))

	policyEng := policy.NewEngine(pool)
	auditRec := gateway.NewPGAuditRecorder(pool)
	gwEngine := gateway.NewEngineFull(pool, gateway.NewExecutionLimiter(120), router, vaultSvc, policyEng, auditRec)
	gwHandler := gateway.NewHandler(gwEngine)
	mcpHandler := mcpserver.NewHandler(pool, gwEngine)
	cpHandler := controlplane.NewHandler(cpSvc, nil)

	mux := http.NewServeMux()
	protect := func(next http.Handler) http.Handler { return next }
	cpHandler.RegisterRoutes(mux, protect)
	cpHandler.RegisterAgentRoutes(mux, protect)
	cpHandler.RegisterPolicyRoutes(mux, protect)
	cpHandler.RegisterObservabilityRoutes(mux)
	gwHandler.RegisterRoutes(mux)
	mcpHandler.RegisterRoutes(mux)

	devAuthFallback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := middleware.WithTenant(r.Context(), middleware.TenantContext{
			Workspace: middleware.WorkspaceInfo{ID: wsID},
			Developer: middleware.DeveloperInfo{ID: devID},
		})
		mux.ServeHTTP(w, r.WithContext(c))
	})
	agentAuth := middleware.NewPGAgentAuthenticator(pool)
	zelServer := httptest.NewServer(middleware.RequestID(middleware.AgentOrDeveloperAuth(agentAuth, func(_ http.Handler) http.Handler {
		return devAuthFallback
	})(mux)))
	defer zelServer.Close()

	// 4. Agent performs MCP `initialize` -> `tools/list` -> `tools/call` across both REST and MCP tools.
	agentHTTP := zelServer.Client()
	callMCP := func(sessID string, body map[string]any) (*http.Response, mcpserver.RPCResponse) {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, zelServer.URL+"/v1/mcp", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+mintedCred.Token)
		req.Header.Set("X-Zel-Principal-Id", devID)
		req.Header.Set("X-Zel-Delegated-Scopes", "hotels:read,hotels:book,crm:read")
		if sessID != "" {
			req.Header.Set("Mcp-Session-Id", sessID)
		}
		resp, err := agentHTTP.Do(req)
		if err != nil {
			t.Fatalf("mcp request failed: %v", err)
		}
		defer resp.Body.Close()
		var rpc mcpserver.RPCResponse
		_ = json.NewDecoder(resp.Body).Decode(&rpc)
		return resp, rpc
	}

	initResp, _ := callMCP("", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	sessID := initResp.Header.Get("Mcp-Session-Id")
	if sessID == "" {
		t.Fatal("initialize did not return Mcp-Session-Id")
	}
	callMCP(sessID, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})

	_, listRPC := callMCP(sessID, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	if listRPC.Error != nil {
		t.Fatalf("tools/list failed: %+v", listRPC.Error)
	}

	// Execute REST capability via MCP `tools/call`.
	_, searchRPC := callMCP(sessID, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      hotelApp.Slug + "__search_hotels",
			"arguments": map[string]any{"city": "Abuja"},
		},
	})
	if searchRPC.Error != nil {
		var status, errorCode, errorMessage string
		var upstreamStatus *int
		_ = pool.QueryRow(ctx, `SELECT status, COALESCE(error_code, ''), COALESCE(error_message, ''), upstream_status_code
			FROM executions WHERE workspace_id = $1 ORDER BY created_at DESC LIMIT 1`, wsID).Scan(&status, &errorCode, &errorMessage, &upstreamStatus)
		t.Fatalf("REST tools/call failed: %+v; execution status=%s error_code=%s message=%s upstream=%v", searchRPC.Error, status, errorCode, errorMessage, upstreamStatus)
	}

	// Execute upstream MCP capability via Zel MCP `tools/call`.
	_, crmRPC := callMCP(sessID, map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      crmApp.Slug + "__lookup_vip",
			"arguments": map[string]any{"email": "ibrahim@example.com"},
		},
	})
	if crmRPC.Error != nil {
		t.Fatalf("upstream MCP tools/call failed: %+v", crmRPC.Error)
	}

	// 5. High-risk `book_hotel` returns pending_confirmation; developer approves via POST /v1/executions/{id}/confirm.
	_, bookRPC := callMCP(sessID, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      hotelApp.Slug + "__book_hotel",
			"arguments": map[string]any{"hotel": "Transcorp Hilton Abuja"},
		},
	})
	rawBook, _ := json.Marshal(bookRPC.Result)
	var bookStructured struct {
		StructuredContent struct {
			ExecutionID       string `json:"execution_id"`
			ConfirmationToken string `json:"confirmation_token"`
		} `json:"structuredContent"`
	}
	_ = json.Unmarshal(rawBook, &bookStructured)
	if bookStructured.StructuredContent.ExecutionID == "" || bookStructured.StructuredContent.ConfirmationToken == "" {
		t.Fatalf("expected pending_confirmation challenge, got %s", string(rawBook))
	}

	confirmReq, _ := http.NewRequest(
		http.MethodPost,
		zelServer.URL+"/v1/executions/"+bookStructured.StructuredContent.ExecutionID+"/confirm",
		strings.NewReader(`{"confirmation_token":"`+bookStructured.StructuredContent.ConfirmationToken+`"}`),
	)
	confirmReq.Header.Set("Content-Type", "application/json")
	confirmResp, err := agentHTTP.Do(confirmReq)
	if err != nil || confirmResp.StatusCode != http.StatusOK {
		t.Fatalf("confirm execution failed: status=%d err=%v", confirmResp.StatusCode, err)
	}
	_ = confirmResp.Body.Close()

	// 6. Query GET /v1/audit-events and GET /v1/metrics/summary to verify complete observability & zero secret exposure.
	auditResp, err := agentHTTP.Get(zelServer.URL + "/v1/audit-events?actor_id=" + agent.ID)
	if err != nil || auditResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/audit-events failed: status=%d err=%v", auditResp.StatusCode, err)
	}
	defer auditResp.Body.Close()
	var auditPayload map[string]any
	_ = json.NewDecoder(auditResp.Body).Decode(&auditPayload)
	auditBytes, _ := json.Marshal(auditPayload)
	if strings.Contains(string(auditBytes), restUpstreamSecret) || strings.Contains(string(auditBytes), mcpUpstreamSecret) {
		t.Fatalf("upstream secret leaked in GET /v1/audit-events: %s", string(auditBytes))
	}
	if int(auditPayload["total"].(float64)) < 5 {
		t.Fatalf("expected at least 5 audit events for agent %s, got %v", agent.ID, auditPayload["total"])
	}

	metricsResp, err := agentHTTP.Get(zelServer.URL + "/v1/metrics/summary")
	if err != nil || metricsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/metrics/summary failed: status=%d err=%v", metricsResp.StatusCode, err)
	}
	defer metricsResp.Body.Close()
	var summary controlplane.MetricsSummary
	_ = json.NewDecoder(metricsResp.Body).Decode(&summary)
	if summary.Succeeded < 3 {
		t.Fatalf("expected at least 3 succeeded executions in metrics summary, got %+v", summary)
	}
}

type multiTLSRoundTripper struct {
	servers map[string]*httptest.Server
}

func (m *multiTLSRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if srv, ok := m.servers[req.URL.Host]; ok {
		return srv.Client().Transport.RoundTrip(req)
	}
	return http.DefaultTransport.RoundTrip(req)
}
