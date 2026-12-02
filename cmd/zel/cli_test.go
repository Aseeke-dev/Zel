package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zel/internal/controlplane"
	"zel/internal/database"
	"zel/internal/middleware"
	"zel/internal/netguard"
	"zel/internal/registry"
	"zel/internal/testdb"
	"zel/internal/vault"
)

const defaultCLITestDBURL = "postgres://zel:zel_dev_password@localhost:5434/zel_test?sslmode=disable"
const testCLIEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestCLIEndToEndWorkflow(t *testing.T) {
	ctx := context.Background()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		dbURL = defaultCLITestDBURL
	}

	pool, err := testdb.NewPool(t, ctx, dbURL, "cli")
	if err != nil {
		t.Fatalf("connect isolated test postgres: %v", err)
	}

	if err := database.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	cipher, err := vault.NewCipherFromEnv(testCLIEncryptionKey)
	if err != nil {
		t.Fatalf("NewCipherFromEnv: %v", err)
	}

	store := controlplane.NewPostgresStore(pool)
	svc := controlplane.NewService(store)
	svc.ConfigureInteroperability(vault.NewService(pool, cipher), netguard.Options{
		AllowHTTP:            true,
		AllowPrivateNetworks: true,
	})

	rl := middleware.NewTenantRateLimiter()
	auth := middleware.TenantAuth(svc)
	protect := func(next http.Handler) http.Handler {
		return auth(rl.Middleware(next))
	}

	mux := http.NewServeMux()
	controlplane.NewHandler(svc, rl).RegisterRoutes(mux, protect)
	ts := httptest.NewServer(middleware.RequestID(mux))
	t.Cleanup(ts.Close)

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, ".zel", "config.json")
	t.Setenv("ZEL_CONFIG_PATH", cfgPath)

	execCLI := func(args ...string) string {
		t.Helper()
		var outBuf, errBuf bytes.Buffer
		if err := run(args, &outBuf, &errBuf); err != nil {
			t.Fatalf("zel %v failed: %v (stderr=%s)", args, err, errBuf.String())
		}
		return outBuf.String()
	}

	// 1. zel init & zel auth whoami
	initOut := execCLI("init",
		"--api-url", ts.URL,
		"--email", "cli-dev@zel.dev",
		"--name", "CLI Developer",
		"--workspace", "cli-workspace",
	)
	if !strings.Contains(initOut, "Workspace initialized:") {
		t.Fatalf("unexpected init output: %s", initOut)
	}
	whoOut := execCLI("auth", "whoami")
	if !strings.Contains(whoOut, "cli-dev@zel.dev") {
		t.Fatalf("unexpected whoami output: %s", whoOut)
	}

	// 2. zel app create
	createJSON := execCLI("app", "create",
		"--name", "Orders Service",
		"--description", "Existing REST API for customer orders",
		"--env", "production",
		"--json",
	)
	var created appRecord
	if err := json.Unmarshal([]byte(createJSON), &created); err != nil {
		t.Fatalf("unmarshal created app: %v", err)
	}

	// 3. zel secret set & zel secret list -> verify secret value is masked
	rawAPIKey := "sk_live_cli_secret_value_8821"
	secretJSON := execCLI("secret", "set",
		"--app", created.ID,
		"--type", "api_key",
		"--key", rawAPIKey,
		"--header", "X-API-Key",
		"--json",
	)
	if strings.Contains(secretJSON, rawAPIKey) {
		t.Fatalf("raw API key leaked in CLI output: %s", secretJSON)
	}
	var cred credentialSummaryView
	if err := json.Unmarshal([]byte(secretJSON), &cred); err != nil {
		t.Fatalf("unmarshal credential summary: %v", err)
	}

	secretListOut := execCLI("secret", "list", "--app", created.ID)
	if !strings.Contains(secretListOut, cred.ID) || strings.Contains(secretListOut, rawAPIKey) {
		t.Fatalf("unexpected secret list output: %s", secretListOut)
	}

	// 4. zel connection set & zel connection get
	connOut := execCLI("connection", "set",
		"--app", created.ID,
		"--protocol", "rest",
		"--base-url", "https://orders.example.com/api",
		"--auth", "api_key",
		"--credential", cred.ID,
	)
	if !strings.Contains(connOut, "https://orders.example.com/api") {
		t.Fatalf("unexpected connection set output: %s", connOut)
	}

	connGetOut := execCLI("connection", "get", "--app", created.ID)
	if !strings.Contains(connGetOut, cred.VaultRef) {
		t.Fatalf("unexpected connection get output: %s", connGetOut)
	}

	// 5. zel import openapi --file
	specFile := filepath.Join(tmpDir, "orders-openapi.yaml")
	specContent := `
openapi: 3.0.3
info:
  title: Orders REST API
  version: 1.0.0
servers:
  - url: https://orders.example.com/api
paths:
  /orders:
    get:
      operationId: list_orders
      summary: List customer orders
      responses:
        "200":
          description: ok
    delete:
      operationId: purge_orders
      summary: Delete all orders
      responses:
        "204":
          description: deleted
`
	if err := os.WriteFile(specFile, []byte(specContent), 0o600); err != nil {
		t.Fatalf("write temp openapi spec: %v", err)
	}

	importOut := execCLI("import", "openapi", "--app", created.ID, "--file", specFile)
	if !strings.Contains(importOut, "Imported 2 capabilities") || !strings.Contains(importOut, "list_orders") {
		t.Fatalf("unexpected import openapi output: %s", importOut)
	}

	// 6. zel cap list -> verify capabilities are present as disabled drafts
	capOut := execCLI("cap", "list", "--app", created.ID)
	if !strings.Contains(capOut, "list_orders") || !strings.Contains(capOut, "purge_orders") || !strings.Contains(capOut, "draft") {
		t.Fatalf("unexpected cap list output: %s", capOut)
	}
}

func TestCLIMCPImportAndConnectionCheck(t *testing.T) {
	ctx := context.Background()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		dbURL = defaultCLITestDBURL
	}

	pool, err := testdb.NewPool(t, ctx, dbURL, "cli")
	if err != nil {
		t.Fatalf("connect isolated test postgres: %v", err)
	}

	if err := database.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	cipher, err := vault.NewCipherFromEnv(testCLIEncryptionKey)
	if err != nil {
		t.Fatalf("NewCipherFromEnv: %v", err)
	}

	store := controlplane.NewPostgresStore(pool)
	svc := controlplane.NewService(store)
	svc.ConfigureInteroperability(vault.NewService(pool, cipher), netguard.Options{
		AllowHTTP:            true,
		AllowPrivateNetworks: true,
	})

	rl := middleware.NewTenantRateLimiter()
	auth := middleware.TenantAuth(svc)
	protect := func(next http.Handler) http.Handler {
		return auth(rl.Middleware(next))
	}

	mux := http.NewServeMux()
	controlplane.NewHandler(svc, rl).RegisterRoutes(mux, protect)
	ts := httptest.NewServer(middleware.RequestID(mux))
	t.Cleanup(ts.Close)

	// Mock upstream Streamable HTTP MCP server requiring a Bearer token
	const upstreamBearer = "tok_mcp_cli_secret_4410"
	mcpTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+upstreamBearer {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized: " + r.Header.Get("Authorization")))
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
			w.Header().Set("Mcp-Session-Id", "sess_cli_mcp_01")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"linear-mcp","version":"1.2.0"}}}`))
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"tools":[
				{"name":"search_issues","description":"Search Linear issues","inputSchema":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}},
				{"name":"delete_issue","description":"Delete a Linear issue","inputSchema":{"type":"object","properties":{"issue_id":{"type":"string"}},"required":["issue_id"]}}
			]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(mcpTS.Close)

	tmpDir := t.TempDir()
	t.Setenv("ZEL_CONFIG_PATH", filepath.Join(tmpDir, ".zel", "config.json"))

	execCLI := func(args ...string) string {
		t.Helper()
		var outBuf, errBuf bytes.Buffer
		if err := run(args, &outBuf, &errBuf); err != nil {
			t.Fatalf("zel %v failed: %v (stderr=%s)", args, err, errBuf.String())
		}
		return outBuf.String()
	}

	// 1. Initialize workspace and create an MCP application
	execCLI("init",
		"--api-url", ts.URL,
		"--email", "mcp-cli@zel.dev",
		"--name", "MCP CLI Dev",
		"--workspace", "mcp-cli-ws",
	)

	createJSON := execCLI("app", "create",
		"--name", "Linear MCP",
		"--description", "Upstream Linear MCP server",
		"--json",
	)
	var created appRecord
	if err := json.Unmarshal([]byte(createJSON), &created); err != nil {
		t.Fatalf("unmarshal app: %v", err)
	}

	// 2. Store Bearer token in Credential Vault
	secretJSON := execCLI("secret", "set",
		"--app", created.ID,
		"--type", "bearer",
		"--token", upstreamBearer,
		"--json",
	)
	if strings.Contains(secretJSON, upstreamBearer) {
		t.Fatalf("raw bearer token leaked in CLI output: %s", secretJSON)
	}
	var cred credentialSummaryView
	if err := json.Unmarshal([]byte(secretJSON), &cred); err != nil {
		t.Fatalf("unmarshal credential: %v", err)
	}

	// 3. Import MCP server via Streamable HTTP
	importOut := execCLI("import", "mcp",
		"--app", created.ID,
		"--url", mcpTS.URL,
		"--transport", "streamable-http",
		"--auth", "bearer",
		"--credential", cred.ID,
	)
	if !strings.Contains(importOut, "Imported 2 capabilities from MCP server linear-mcp") || strings.Contains(importOut, upstreamBearer) {
		t.Fatalf("unexpected import mcp output: %s", importOut)
	}

	// 4. Re-verify connectivity via `zel connection check`
	checkOut := execCLI("connection", "check", "--app", created.ID)
	if !strings.Contains(checkOut, "Connection Check: HEALTHY") || !strings.Contains(checkOut, "Tools Found:   2") {
		t.Fatalf("unexpected connection check output: %s", checkOut)
	}

	// 5. Confirm capabilities are listed as disabled drafts
	capOut := execCLI("cap", "list", "--app", created.ID)
	if !strings.Contains(capOut, "search_issues") || !strings.Contains(capOut, "delete_issue") || !strings.Contains(capOut, "draft") {
		t.Fatalf("unexpected cap list output: %s", capOut)
	}
}

func TestMonth1GovernanceAndRegistryE2E(t *testing.T) {
	ctx := context.Background()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		dbURL = defaultCLITestDBURL
	}

	pool, err := testdb.NewPool(t, ctx, dbURL, "cli")
	if err != nil {
		t.Fatalf("connect isolated test postgres: %v", err)
	}

	if err := database.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	cipher, err := vault.NewCipherFromEnv(testCLIEncryptionKey)
	if err != nil {
		t.Fatalf("NewCipherFromEnv: %v", err)
	}

	store := controlplane.NewPostgresStore(pool)
	svc := controlplane.NewService(store)
	svc.ConfigureInteroperability(vault.NewService(pool, cipher), netguard.Options{
		AllowHTTP:            true,
		AllowPrivateNetworks: true,
	})

	rl := middleware.NewTenantRateLimiter()
	auth := middleware.TenantAuth(svc)
	protect := func(next http.Handler) http.Handler {
		return auth(rl.Middleware(next))
	}

	mux := http.NewServeMux()
	controlplane.NewHandler(svc, rl).RegisterRoutes(mux, protect)
	registry.NewHandler(registry.NewService(pool)).RegisterRoutes(mux, protect)

	ts := httptest.NewServer(middleware.RequestID(mux))
	t.Cleanup(ts.Close)

	// Mock 1: Streamable HTTP MCP Server
	const streamBearer = "tok_month1_streamable_secret_1122"
	streamMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+streamBearer {
			w.WriteHeader(http.StatusUnauthorized)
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
			w.Header().Set("Mcp-Session-Id", "sess_m1_stream")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"linear-mcp","version":"2.0.0"}}}`))
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"tools":[
				{"name":"search_issues","description":"Search Linear issues","inputSchema":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}},
				{"name":"delete_issue","description":"Delete a Linear issue","inputSchema":{"type":"object","properties":{"issue_id":{"type":"string"}},"required":["issue_id"]}}
			]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(streamMCP.Close)

	// Mock 2: Legacy HTTP+SSE MCP Server
	sseSessions := make(map[string]chan string)
	sseMux := http.NewServeMux()
	sseMux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		flusher := w.(http.Flusher)
		ch := make(chan string, 8)
		sseSessions["m1_sse_1"] = ch
		defer delete(sseSessions, "m1_sse_1")

		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: endpoint\ndata: /messages?sessionId=m1_sse_1\n\n"))
		flusher.Flush()

		for {
			select {
			case <-r.Context().Done():
				return
			case msg := <-ch:
				_, _ = w.Write([]byte("event: message\ndata: " + msg + "\n\n"))
				flusher.Flush()
			}
		}
	})
	sseMux.HandleFunc("/messages", func(w http.ResponseWriter, r *http.Request) {
		ch := sseSessions[r.URL.Query().Get("sessionId")]
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			ch <- `{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"notes-sse-mcp","version":"1.0.0"}}}`
		case "tools/list":
			ch <- `{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"tools":[{"name":"search_notes","description":"Search workspace notes","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}}}]}}`
		}
		w.WriteHeader(http.StatusAccepted)
	})
	legacySSEMCP := httptest.NewServer(sseMux)
	t.Cleanup(legacySSEMCP.Close)

	tmpDir := t.TempDir()
	t.Setenv("ZEL_CONFIG_PATH", filepath.Join(tmpDir, ".zel", "config.json"))

	execCLI := func(args ...string) string {
		t.Helper()
		var outBuf, errBuf bytes.Buffer
		if err := run(args, &outBuf, &errBuf); err != nil {
			t.Fatalf("zel %v failed: %v (stderr=%s)", args, err, errBuf.String())
		}
		return outBuf.String()
	}

	// 1. Onboard workspace
	execCLI("init", "--api-url", ts.URL, "--email", "m1@zel.dev", "--name", "Month1 Dev", "--workspace", "m1-ws")

	// 2. Register REST/OpenAPI application, approve 1 of 2 tools, and publish v1
	var restApp appRecord
	_ = json.Unmarshal([]byte(execCLI("app", "create", "--name", "Billing REST", "--env", "production", "--json")), &restApp)

	const restAPIKey = "sk_live_month1_rest_secret_7788"
	var restCred credentialSummaryView
	_ = json.Unmarshal([]byte(execCLI("secret", "set", "--app", restApp.ID, "--type", "api_key", "--key", restAPIKey, "--json")), &restCred)

	execCLI("connection", "set", "--app", restApp.ID, "--protocol", "rest", "--base-url", "https://billing.example.com/v1", "--auth", "api_key", "--credential", restCred.ID)

	specPath := filepath.Join(tmpDir, "billing.yaml")
	_ = os.WriteFile(specPath, []byte(`
openapi: 3.0.3
info:
  title: Billing API
  version: 1.0.0
paths:
  /invoices/{id}:
    get:
      operationId: get_invoice
      summary: Retrieve invoice details
      responses:
        "200":
          description: ok
  /invoices/{id}/refund:
    post:
      operationId: refund_invoice
      summary: Issue full refund
      responses:
        "200":
          description: refunded
`), 0o600)

	var restImport struct {
		Capabilities []capabilityDTO `json:"capabilities"`
	}
	_ = json.Unmarshal([]byte(execCLI("import", "openapi", "--app", restApp.ID, "--file", specPath, "--json")), &restImport)

	var getInvoiceID string
	for _, c := range restImport.Capabilities {
		if c.Name == "get_invoice" {
			getInvoiceID = c.ID
		}
	}

	inspectOut := execCLI("cap", "inspect", getInvoiceID)
	if !strings.Contains(inspectOut, "GET /invoices/{id}") {
		t.Fatalf("unexpected cap inspect output: %s", inspectOut)
	}

	execCLI("cap", "update", getInvoiceID, "--enable", "--risk", "low", "--permissions", "billing:read")
	pubRestOut := execCLI("app", "publish", restApp.ID)
	if !strings.Contains(pubRestOut, "Version:      v1") {
		t.Fatalf("unexpected app publish output: %s", pubRestOut)
	}

	// 3. Register Streamable HTTP MCP application, approve `search_issues`, and publish v1
	var mcpApp appRecord
	_ = json.Unmarshal([]byte(execCLI("app", "create", "--name", "Linear MCP", "--env", "production", "--json")), &mcpApp)

	var mcpCred credentialSummaryView
	_ = json.Unmarshal([]byte(execCLI("secret", "set", "--app", mcpApp.ID, "--type", "bearer", "--token", streamBearer, "--json")), &mcpCred)

	var mcpImport struct {
		Capabilities []capabilityDTO `json:"capabilities"`
	}
	_ = json.Unmarshal([]byte(execCLI("import", "mcp", "--app", mcpApp.ID, "--url", streamMCP.URL, "--transport", "streamable-http", "--auth", "bearer", "--credential", mcpCred.ID, "--json")), &mcpImport)

	for _, c := range mcpImport.Capabilities {
		if c.Name == "search_issues" {
			execCLI("cap", "update", c.ID, "--enable", "--risk", "low")
		}
	}
	execCLI("app", "publish", mcpApp.ID)

	// 4. Register Legacy HTTP+SSE MCP application, approve `search_notes`, and publish v1
	var sseApp appRecord
	_ = json.Unmarshal([]byte(execCLI("app", "create", "--name", "Notes SSE MCP", "--env", "production", "--json")), &sseApp)

	var sseImport struct {
		Capabilities []capabilityDTO `json:"capabilities"`
	}
	_ = json.Unmarshal([]byte(execCLI("import", "mcp", "--app", sseApp.ID, "--url", legacySSEMCP.URL+"/sse", "--transport", "sse", "--json")), &sseImport)
	execCLI("cap", "update", sseImport.Capabilities[0].ID, "--enable")
	execCLI("app", "publish", sseApp.ID)

	// 5. Query Tenant Discovery Registry & verify secret-free normalized output
	regAppsOut := execCLI("registry", "apps")
	if !strings.Contains(regAppsOut, "Billing REST") || !strings.Contains(regAppsOut, "Linear MCP") || !strings.Contains(regAppsOut, "Notes SSE MCP") {
		t.Fatalf("expected all 3 published apps in registry apps output: %s", regAppsOut)
	}

	regCapsJSON := execCLI("registry", "list", "--json")
	if strings.Contains(regCapsJSON, restAPIKey) || strings.Contains(regCapsJSON, streamBearer) {
		t.Fatalf("plaintext secret leaked in registry output: %s", regCapsJSON)
	}
	if !strings.Contains(regCapsJSON, "get_invoice") || !strings.Contains(regCapsJSON, "search_issues") || !strings.Contains(regCapsJSON, "search_notes") {
		t.Fatalf("expected all 3 approved capabilities in registry list: %s", regCapsJSON)
	}
	if strings.Contains(regCapsJSON, "refund_invoice") || strings.Contains(regCapsJSON, "delete_issue") {
		t.Fatalf("unapproved capabilities must not appear in default registry list: %s", regCapsJSON)
	}

	// Verify protocol filter works across MCP vs REST
	mcpOnlyOut := execCLI("registry", "list", "--protocol", "mcp")
	if !strings.Contains(mcpOnlyOut, "search_issues") || !strings.Contains(mcpOnlyOut, "search_notes") || strings.Contains(mcpOnlyOut, "get_invoice") {
		t.Fatalf("unexpected --protocol mcp filtered output: %s", mcpOnlyOut)
	}

	// Verify immutable version history
	verOut := execCLI("app", "versions", restApp.ID)
	if !strings.Contains(verOut, "v1") {
		t.Fatalf("expected v1 in app versions output: %s", verOut)
	}
}
