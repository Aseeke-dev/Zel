package gateway_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"zel/internal/capability"
	"zel/internal/controlplane"
	"zel/internal/gateway"
)

type stubAdapter struct {
	mu    sync.Mutex
	calls []gateway.Invocation
	delay time.Duration
	resp  gateway.AdapterResult
	err   error
}

func (s *stubAdapter) Execute(ctx context.Context, inv gateway.Invocation) (gateway.AdapterResult, error) {
	s.mu.Lock()
	s.calls = append(s.calls, inv)
	s.mu.Unlock()

	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return gateway.AdapterResult{}, ctx.Err()
		}
	}
	if s.err != nil {
		return gateway.AdapterResult{}, s.err
	}
	return s.resp, nil
}

type memResolver struct {
	target gateway.ResolvedTarget
	err    error
}

func (m *memResolver) Resolve(_ context.Context, _ gateway.ResolveRequest) (gateway.ResolvedTarget, error) {
	if m.err != nil {
		return gateway.ResolvedTarget{}, m.err
	}
	return m.target, nil
}

type memRepo struct {
	mu      sync.Mutex
	records map[string]gateway.ExecutionRecord
}

func newMemRepo() *memRepo {
	return &memRepo{records: make(map[string]gateway.ExecutionRecord)}
}

func (r *memRepo) Create(_ context.Context, rec gateway.ExecutionRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records[rec.ID] = rec
	return nil
}

func (r *memRepo) Complete(_ context.Context, execID, workspaceID string, status gateway.ExecutionStatus, upstreamStatusCode *int, latencyMs int64, errCode, errMsg *string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[execID]
	if !ok || rec.WorkspaceID != workspaceID {
		return gateway.ErrNotFound
	}
	now := time.Now().UTC()
	rec.Status = status
	rec.UpstreamStatusCode = upstreamStatusCode
	rec.LatencyMs = latencyMs
	rec.ErrorCode = errCode
	rec.ErrorMessage = errMsg
	rec.CompletedAt = &now
	r.records[execID] = rec
	return nil
}

func (r *memRepo) GetByID(_ context.Context, workspaceID, execID string) (gateway.ExecutionRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[execID]
	if !ok || rec.WorkspaceID != workspaceID {
		return gateway.ExecutionRecord{}, gateway.ErrNotFound
	}
	return rec, nil
}

func (r *memRepo) List(_ context.Context, workspaceID string, _ gateway.ListExecutionsFilter) ([]gateway.ExecutionRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []gateway.ExecutionRecord
	for _, rec := range r.records {
		if rec.WorkspaceID == workspaceID {
			out = append(out, rec)
		}
	}
	return out, nil
}

func TestRouter_ProtocolAndNetworkDispatch(t *testing.T) {
	ctx := context.Background()
	status200 := 200

	restStub := &stubAdapter{resp: gateway.AdapterResult{Output: map[string]any{"source": "rest"}, UpstreamStatusCode: &status200}}
	mcpStub := &stubAdapter{resp: gateway.AdapterResult{Output: map[string]any{"source": "mcp"}, UpstreamStatusCode: &status200}}
	tunnelStub := &stubAdapter{resp: gateway.AdapterResult{Output: map[string]any{"source": "connector"}, UpstreamStatusCode: &status200}}

	router := gateway.NewRouter()
	router.RegisterProtocolAdapter(gateway.ProtocolREST, restStub)
	router.RegisterProtocolAdapter(gateway.ProtocolMCP, mcpStub)

	// 1. Public REST dispatch
	res, err := router.Route(ctx, gateway.Invocation{
		Capability: capability.CanonicalCapability{SourceProtocol: "rest"},
		Connection: gateway.ResolvedConnection{NetworkMode: "public", Protocol: "rest"},
	})
	if err != nil || res.Output.(map[string]any)["source"] != "rest" {
		t.Fatalf("expected rest dispatch, got res=%+v err=%v", res, err)
	}

	// 2. Public MCP dispatch
	res, err = router.Route(ctx, gateway.Invocation{
		Capability: capability.CanonicalCapability{SourceProtocol: "mcp"},
		Connection: gateway.ResolvedConnection{NetworkMode: "public", Protocol: "mcp"},
	})
	if err != nil || res.Output.(map[string]any)["source"] != "mcp" {
		t.Fatalf("expected mcp dispatch, got res=%+v err=%v", res, err)
	}

	// 3. Connector mode fails closed when no tunnel is attached, then succeeds once attached
	connectorInv := gateway.Invocation{
		Capability: capability.CanonicalCapability{SourceProtocol: "rest"},
		Connection: gateway.ResolvedConnection{ID: "conn_priv_1", NetworkMode: "connector", Protocol: "rest"},
	}
	if _, err := router.Route(ctx, connectorInv); !errors.Is(err, gateway.ErrConnectorUnavailable) {
		t.Fatalf("expected ErrConnectorUnavailable, got %v", err)
	}

	router.SetConnectorTunnel(tunnelStub)
	res, err = router.Route(ctx, connectorInv)
	if err != nil || res.Output.(map[string]any)["source"] != "connector" {
		t.Fatalf("expected connector tunnel dispatch, got res=%+v err=%v", res, err)
	}
}

func TestEngine_CorrelationTimeoutAndRateLimits(t *testing.T) {
	ctx := context.Background()
	status200 := 200
	verID := "ver_v1_test"
	rpm1 := 1

	target := gateway.ResolvedTarget{
		WorkspaceID:     "ws_phase3",
		ApplicationID:   "app_phase3",
		ApplicationName: "Hotels",
		ApplicationSlug: "hotels",
		AppStatus:       "published",
		VersionID:       &verID,
		Mode:            gateway.ModeLive,
		Capability: capability.CanonicalCapability{
			ID:             "cap_search",
			Name:           "search_hotels",
			SourceProtocol: "rest",
			TimeoutMs:      120,
			RateLimitRPM:   &rpm1,
			Enabled:        true,
		},
		Connection: gateway.ResolvedConnection{
			ID:          "conn_phase3",
			Protocol:    "rest",
			BaseURL:     "https://api.example.com",
			NetworkMode: "public",
		},
	}

	// 1. Successful call propagates req_... and exec_... and persists StatusSucceeded.
	fastAdapter := &stubAdapter{
		resp: gateway.AdapterResult{
			Output:             map[string]any{"hotels": []string{"Transcorp Hilton"}},
			UpstreamStatusCode: &status200,
		},
	}
	router := gateway.NewRouter()
	router.RegisterProtocolAdapter(gateway.ProtocolREST, fastAdapter)
	repo := newMemRepo()
	limiter := gateway.NewExecutionLimiter(60)
	engine := gateway.NewEngineWithDeps(&memResolver{target: target}, repo, limiter, router)

	resp, err := engine.Execute(ctx, gateway.ExecuteRequest{
		WorkspaceID:  "ws_phase3",
		CapabilityID: "cap_search",
		RequestID:    "req_corr_123",
		ActorType:    "agent",
		ActorID:      "agt_demo_1",
		Arguments:    map[string]any{"city": "Abuja"},
	})
	if err != nil {
		t.Fatalf("expected successful execute, got %v", err)
	}
	if !strings.HasPrefix(resp.ExecutionID, "exec_") {
		t.Fatalf("expected exec_ prefix, got %q", resp.ExecutionID)
	}
	if resp.Status != gateway.StatusSucceeded {
		t.Fatalf("expected StatusSucceeded, got %q", resp.Status)
	}
	if len(fastAdapter.calls) != 1 || fastAdapter.calls[0].RequestID != "req_corr_123" || fastAdapter.calls[0].ExecutionID != resp.ExecutionID {
		t.Fatalf("correlation IDs not propagated to adapter: %+v", fastAdapter.calls)
	}

	// 2. Second immediate call hits the 1 RPM capability limit and records StatusDenied without calling adapter.
	_, err = engine.Execute(ctx, gateway.ExecuteRequest{
		WorkspaceID:  "ws_phase3",
		CapabilityID: "cap_search",
		RequestID:    "req_corr_124",
		ActorID:      "agt_demo_1",
	})
	if !errors.Is(err, gateway.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on 2nd call, got %v", err)
	}
	if len(fastAdapter.calls) != 1 {
		t.Fatalf("expected rate-limited call not to reach adapter, got %d calls", len(fastAdapter.calls))
	}

	// 3. Slow upstream adapter exceeds capability timeout_ms (120ms) and records StatusTimedOut.
	slowAdapter := &stubAdapter{delay: 500 * time.Millisecond}
	slowRouter := gateway.NewRouter()
	slowRouter.RegisterProtocolAdapter(gateway.ProtocolREST, slowAdapter)
	slowRepo := newMemRepo()
	slowEngine := gateway.NewEngineWithDeps(&memResolver{target: target}, slowRepo, gateway.NewExecutionLimiter(60), slowRouter)

	timedOutResp, err := slowEngine.Execute(ctx, gateway.ExecuteRequest{
		WorkspaceID:  "ws_phase3",
		CapabilityID: "cap_search",
		RequestID:    "req_corr_timeout",
		ActorID:      "agt_demo_1",
	})
	if !errors.Is(err, gateway.ErrUpstreamTimeout) {
		t.Fatalf("expected ErrUpstreamTimeout, got %v", err)
	}
	if timedOutResp.Status != gateway.StatusTimedOut {
		t.Fatalf("expected StatusTimedOut, got %q", timedOutResp.Status)
	}
	rec, err := slowRepo.GetByID(ctx, "ws_phase3", timedOutResp.ExecutionID)
	if err != nil || rec.Status != gateway.StatusTimedOut || rec.ErrorCode == nil || *rec.ErrorCode != "upstream_timeout" {
		t.Fatalf("expected persisted timed_out record, got %+v err=%v", rec, err)
	}
}

func TestEngine_PostgresEndToEndWithMockAdapters(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL engine integration test")
	}
	pool := openGatewayTestPool(t)
	ctx := context.Background()

	cpStore := controlplane.NewPostgresStore(pool)
	cpSvc := controlplane.NewService(cpStore)
	onboard, err := cpSvc.OnboardDeveloper(ctx, controlplane.OnboardInput{
		Email:         "engine-pg@zel.dev",
		Name:          "Engine PG Tester",
		WorkspaceSlug: "engine-pg-test",
		WorkspaceName: "Engine PG WS",
	})
	if err != nil {
		t.Fatalf("onboard: %v", err)
	}
	wsID := onboard.Workspace.ID
	devID := onboard.Developer.ID

	app, err := cpSvc.CreateApplication(ctx, wsID, devID, controlplane.CreateApplicationInput{
		Name:        "CRM MCP App",
		Environment: "production",
	})
	if err != nil {
		t.Fatalf("create app: %v", err)
	}
	now := time.Now().UTC()
	if _, err := cpStore.UpsertConnection(ctx, wsID, devID, controlplane.Connection{
		ID:            "conn_engine_pg_test",
		WorkspaceID:   wsID,
		ApplicationID: app.ID,
		Protocol:      "mcp",
		Transport:     "streamable_http",
		BaseURL:       "https://mcp.crm.example.com/mcp",
		NetworkMode:   "public",
		AuthType:      "none",
		AuthConfig:    map[string]any{},
		HealthStatus:  "unknown",
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatalf("upsert connection: %v", err)
	}

	capID := "cap_pg_list_customers"
	if _, err := pool.Exec(ctx, `
		INSERT INTO capabilities (
			id, workspace_id, application_id, name, description, source_protocol,
			execution_mapping, input_schema, required_permissions, risk_level,
			confirmation_required, timeout_ms, enabled, status, created_at, updated_at
		) VALUES (
			$1, $2, $3, 'list_customers', 'List customers', 'mcp',
			'{"mcp_tool_name":"list_customers"}'::jsonb,
			'{"type":"object"}'::jsonb,
			'[]'::jsonb, 'low', FALSE, 5000, TRUE, 'approved', $4, $4
		)
	`, capID, wsID, app.ID, now); err != nil {
		t.Fatalf("insert capability: %v", err)
	}

	if _, err := cpSvc.PublishApplication(ctx, wsID, devID, app.ID); err != nil {
		t.Fatalf("publish app: %v", err)
	}

	status200 := 200
	mcpStub := &stubAdapter{
		resp: gateway.AdapterResult{
			Output:             map[string]any{"customers": []string{"Acme Corp"}},
			UpstreamStatusCode: &status200,
		},
	}
	router := gateway.NewRouter()
	router.RegisterProtocolAdapter(gateway.ProtocolMCP, mcpStub)
	engine := gateway.NewEngine(pool, gateway.NewExecutionLimiter(120), router)

	resp, err := engine.Execute(ctx, gateway.ExecuteRequest{
		WorkspaceID:  wsID,
		CapabilityID: capID,
		RequestID:    "req_pg_001",
		ActorType:    "developer",
		ActorID:      devID,
	})
	if err != nil {
		t.Fatalf("engine execute: %v", err)
	}
	if resp.Status != gateway.StatusSucceeded || resp.VersionID == nil {
		t.Fatalf("unexpected execute response: %+v", resp)
	}

	stored, err := engine.GetExecution(ctx, wsID, resp.ExecutionID)
	if err != nil {
		t.Fatalf("get execution from postgres: %v", err)
	}
	if stored.RequestID != "req_pg_001" || stored.Status != gateway.StatusSucceeded {
		t.Fatalf("unexpected stored execution row: %+v", stored)
	}
}
