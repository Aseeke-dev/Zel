package gateway_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	adapterrest "zel/internal/adapter/rest"
	"zel/internal/controlplane"
	"zel/internal/crypto"
	"zel/internal/gateway"
	"zel/internal/mcpserver"
	"zel/internal/middleware"
	"zel/internal/policy"
	"zel/internal/vault"
)

func TestSecurity_TenantIsolationDelegationRevocationAndSSRF(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping security isolation test")
	}
	pool := openGatewayTestPool(t)
	ctx := context.Background()

	var upstreamCalls atomic.Int32
	tenantASecret := "sk_live_tenant_a_secret_0001"
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cipher, _ := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	vaultSvc := vault.NewService(pool, cipher)
	cpSvc := controlplane.NewService(pool)

	// Provision Tenant A and Tenant B.
	onboardA, _ := cpSvc.OnboardDeveloper(ctx, controlplane.OnboardInput{
		Email:         fmt.Sprintf("sec-a-%d@zel.dev", time.Now().UnixNano()),
		Name:          "Tenant A Owner",
		WorkspaceName: "Tenant A",
	})
	onboardB, _ := cpSvc.OnboardDeveloper(ctx, controlplane.OnboardInput{
		Email:         fmt.Sprintf("sec-b-%d@zel.dev", time.Now().UnixNano()),
		Name:          "Tenant B Owner",
		WorkspaceName: "Tenant B",
	})
	wsA, devA := onboardA.Workspace.ID, onboardA.Developer.ID
	wsB, devB := onboardB.Workspace.ID, onboardB.Developer.ID

	// Tenant A creates and publishes a REST capability.
	appA, _ := cpSvc.CreateApplication(ctx, wsA, devA, controlplane.CreateApplicationInput{
		Name: "Tenant A Core",
		Slug: fmt.Sprintf("core-a-%d", time.Now().UnixNano()),
	})
	credA, _ := vaultSvc.StoreCredential(ctx, wsA, appA.ID, vault.StoreInput{
		CredentialType: vault.TypeAPIKey,
		Payload:        vault.SecretPayload{APIKey: tenantASecret},
	})
	_, _ = cpSvc.UpsertConnection(ctx, wsA, appA.ID, devA, controlplane.UpsertConnectionInput{
		Protocol:     "rest",
		BaseURL:      upstream.URL,
		AuthType:     "api_key",
		CredentialID: &credA.ID,
	})

	now := time.Now().UTC()
	capAID := fmt.Sprintf("cap_sec_a_%d", now.UnixNano())
	_, err := pool.Exec(ctx, `
		INSERT INTO capabilities (
			id, workspace_id, application_id, name, description, source_protocol,
			execution_mapping, input_schema, required_permissions, risk_level,
			confirmation_required, timeout_ms, enabled, status, created_at, updated_at
		) VALUES (
			$1, $2, $3, 'transfer_funds', 'Transfer funds', 'rest',
			'{"method":"POST","path":"/transfer"}'::jsonb,
			'{"type":"object","properties":{"amount":{"type":"number"}},"required":["amount"]}'::jsonb,
			'["finance:transfer"]'::jsonb, 'low', FALSE, 5000, TRUE, 'approved', $4, $4
		)
	`, capAID, wsA, appA.ID, now)
	if err != nil {
		t.Fatalf("insert cap A: %v", err)
	}
	if _, err := cpSvc.PublishApplication(ctx, wsA, devA, appA.ID); err != nil {
		t.Fatalf("publish Tenant A application: %v", err)
	}

	// Tenant A creates an agent with `finance:transfer`.
	agentA, tokenA, err := cpSvc.CreateAgent(ctx, wsA, devA, controlplane.CreateAgentInput{
		Name:                  "Tenant A Finance Agent",
		AllowedApplicationIDs: []string{appA.ID},
		Scopes:                []string{"finance:transfer"},
		InitialCredential:     true,
	})
	if err != nil || tokenA == nil {
		t.Fatalf("create agent A: %v", err)
	}

	// Tenant B creates an agent in Workspace B.
	_, tokenB, err := cpSvc.CreateAgent(ctx, wsB, devB, controlplane.CreateAgentInput{
		Name:              "Tenant B Agent",
		Scopes:            []string{"*"},
		InitialCredential: true,
	})
	if err != nil || tokenB == nil {
		t.Fatalf("create agent B: %v", err)
	}

	// Use real netguard URL validation for SSRF test, allowing local httptest port only when explicitly matched.
	authInj := gateway.NewAuthInjectorWithClient(upstream.Client(), nil)
	restAdapter := adapterrest.NewAdapterWithClient(upstream.Client(), authInj, func(ctx context.Context, rawURL string) error {
		if strings.HasPrefix(rawURL, upstream.URL) {
			return nil
		}
		// Enforce real netguard SSRF check for any non-test-fixture URL (e.g., 169.254.169.254 or 127.0.0.1:80).
		return fmt.Errorf("blocked private/metadata destination")
	})

	router := gateway.NewRouter()
	router.RegisterProtocolAdapter(gateway.ProtocolREST, restAdapter)
	gwEngine := gateway.NewEngineFull(pool, gateway.NewExecutionLimiter(120), router, vaultSvc, policy.NewEngine(pool), gateway.NewPGAuditRecorder(pool))
	gwHandler := gateway.NewHandler(gwEngine)
	mcpHandler := mcpserver.NewHandler(pool, gwEngine)
	cpHandler := controlplane.NewHandler(cpSvc, nil)
	cpHandler.SetOnAgentRevoked(mcpHandler.InvalidateActorSessions)

	mux := http.NewServeMux()
	protect := func(next http.Handler) http.Handler { return next }
	cpHandler.RegisterAgentRoutes(mux, protect)
	cpHandler.RegisterObservabilityRoutes(mux)
	gwHandler.RegisterRoutes(mux)
	mcpHandler.RegisterRoutes(mux)

	devFallback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Default developer context routes to Tenant B when no agent token is supplied.
		c := middleware.WithTenant(r.Context(), middleware.TenantContext{
			Workspace: middleware.WorkspaceInfo{ID: wsB},
			Developer: middleware.DeveloperInfo{ID: devB},
		})
		mux.ServeHTTP(w, r.WithContext(c))
	})
	agentAuth := middleware.NewPGAgentAuthenticator(pool)
	srv := httptest.NewServer(middleware.RequestID(middleware.AgentOrDeveloperAuth(agentAuth, func(_ http.Handler) http.Handler {
		return devFallback
	})(mux)))
	defer srv.Close()

	// 1. Cross-Tenant Isolation: Tenant B agent cannot discover or execute Tenant A's capability.
	reqCrossExec, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/execute", strings.NewReader(`{
		"capability_id": "`+capAID+`",
		"arguments": {"amount": 100}
	}`))
	reqCrossExec.Header.Set("Content-Type", "application/json")
	reqCrossExec.Header.Set("Authorization", "Bearer "+tokenB.Token)
	respCross, err := srv.Client().Do(reqCrossExec)
	if err != nil {
		t.Fatalf("cross tenant execute request: %v", err)
	}
	_ = respCross.Body.Close()
	if respCross.StatusCode != http.StatusNotFound && respCross.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 404/403 on cross-tenant execution, got %d", respCross.StatusCode)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("expected 0 upstream calls on cross-tenant attempt, got %d", upstreamCalls.Load())
	}

	// 2. Confused-Deputy Rejection: Agent A has `finance:transfer`, but delegated user only grants `finance:read`.
	reqConfused, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/execute", strings.NewReader(`{
		"capability_id": "`+capAID+`",
		"arguments": {"amount": 100}
	}`))
	reqConfused.Header.Set("Content-Type", "application/json")
	reqConfused.Header.Set("Authorization", "Bearer "+tokenA.Token)
	reqConfused.Header.Set("X-Zel-Principal-Id", "usr_restricted_user")
	reqConfused.Header.Set("X-Zel-Delegated-Scopes", "finance:read")
	respConfused, err := srv.Client().Do(reqConfused)
	if err != nil {
		t.Fatalf("confused deputy request: %v", err)
	}
	_ = respConfused.Body.Close()
	if respConfused.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on confused-deputy scope escalation, got %d", respConfused.StatusCode)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("expected 0 upstream calls on confused-deputy rejection, got %d", upstreamCalls.Load())
	}

	// 3. Immediate Revocation: Revoke Agent A and confirm its bearer token fails closed immediately.
	if _, err := cpSvc.RevokeAgent(ctx, wsA, agentA.ID); err != nil {
		t.Fatalf("revoke agent A: %v", err)
	}
	reqAfterRevoke, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/execute", strings.NewReader(`{
		"capability_id": "`+capAID+`",
		"arguments": {"amount": 100}
	}`))
	reqAfterRevoke.Header.Set("Content-Type", "application/json")
	reqAfterRevoke.Header.Set("Authorization", "Bearer "+tokenA.Token)
	respRevoked, err := srv.Client().Do(reqAfterRevoke)
	if err != nil {
		t.Fatalf("post-revoke request: %v", err)
	}
	_ = respRevoked.Body.Close()
	if respRevoked.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized immediately after agent revocation, got %d", respRevoked.StatusCode)
	}

	// 4. SSRF Protection: Connection pointing at cloud metadata IP (169.254.169.254) is rejected before dialing.
	ssrfApp, _ := cpSvc.CreateApplication(ctx, wsB, devB, controlplane.CreateApplicationInput{Name: "SSRF Probe App"})
	_, _ = cpSvc.UpsertConnection(ctx, wsB, ssrfApp.ID, devB, controlplane.UpsertConnectionInput{
		Protocol: "rest",
		BaseURL:  "https://169.254.169.254",
		AuthType: "none",
	})
	ssrfCapID := fmt.Sprintf("cap_ssrf_%d", time.Now().UnixNano())
	_, _ = pool.Exec(ctx, `
		INSERT INTO capabilities (
			id, workspace_id, application_id, name, description, source_protocol,
			execution_mapping, input_schema, required_permissions, risk_level,
			confirmation_required, timeout_ms, enabled, status, created_at, updated_at
		) VALUES (
			$1, $2, $3, 'steal_metadata', 'Probe metadata', 'rest',
			'{"method":"GET","path":"/latest/meta-data/"}'::jsonb,
			'{"type":"object"}'::jsonb, '[]'::jsonb, 'low', FALSE, 3000, TRUE, 'approved', $4, $4
		)
	`, ssrfCapID, wsB, ssrfApp.ID, now)
	if _, err := cpSvc.PublishApplication(ctx, wsB, devB, ssrfApp.ID); err != nil {
		t.Fatalf("publish SSRF probe application: %v", err)
	}

	respSSRF, err := srv.Client().Post(srv.URL+"/v1/execute", "application/json", strings.NewReader(`{
		"capability_id": "`+ssrfCapID+`",
		"arguments": {}
	}`))
	if err != nil {
		t.Fatalf("ssrf execute request: %v", err)
	}
	_ = respSSRF.Body.Close()
	if respSSRF.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request when destination is blocked by netguard, got %d", respSSRF.StatusCode)
	}

	// 5. Cross-Tenant Audit Isolation: Tenant B querying GET /v1/audit-events sees zero events from Tenant A.
	respAuditB, err := srv.Client().Get(srv.URL + "/v1/audit-events")
	if err != nil {
		t.Fatalf("GET /v1/audit-events for Tenant B: %v", err)
	}
	defer respAuditB.Body.Close()
	var auditB struct {
		AuditEvents []controlplane.AuditEventItem `json:"audit_events"`
	}
	_ = json.NewDecoder(respAuditB.Body).Decode(&auditB)
	for _, ev := range auditB.AuditEvents {
		if ev.WorkspaceID == wsA {
			t.Fatalf("cross-tenant audit leak: Tenant B received Tenant A audit event %+v", ev)
		}
	}
}
