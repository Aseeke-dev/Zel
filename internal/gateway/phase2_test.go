package gateway_test

import (
	"context"
	"os"
	"testing"
	"time"

	"zel/internal/capability"
	"zel/internal/controlplane"
	"zel/internal/database"
	"zel/internal/gateway"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestExecutionLimiter_TwoTierQuota(t *testing.T) {
	limiter := gateway.NewExecutionLimiter(10) // 10 RPM workspace limit
	capLimit := 2                              // 2 RPM per-capability override

	// First 2 calls succeed (both workspace and capability buckets have tokens).
	for i := 0; i < 2; i++ {
		allowed, retryAfter := limiter.Allow("ws_1", "cap_1", &capLimit)
		if !allowed || retryAfter != 0 {
			t.Fatalf("call %d expected allowed, got allowed=%v retryAfter=%v", i+1, allowed, retryAfter)
		}
	}

	// 3rd call hits the per-capability 2 RPM limit without draining workspace tokens for other capabilities.
	allowed, retryAfter := limiter.Allow("ws_1", "cap_1", &capLimit)
	if allowed {
		t.Fatal("expected 3rd call on cap_1 to be rate limited")
	}
	if retryAfter <= 0 {
		t.Fatalf("expected positive retryAfter duration, got %v", retryAfter)
	}

	// A different capability in the same workspace still has workspace quota remaining.
	allowedOther, _ := limiter.Allow("ws_1", "cap_2", nil)
	if !allowedOther {
		t.Fatal("expected cap_2 in ws_1 to still be allowed")
	}
}

func openGatewayTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL gateway integration test")
	}

	ctx := context.Background()
	pool, err := database.ConnectPool(ctx, dbURL)
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := database.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	_, err = pool.Exec(ctx, `
		TRUNCATE TABLE
			executions, audit_events, capabilities, connections, credentials,
			application_versions, application_members, applications,
			api_keys, workspace_members, workspaces, developers
		CASCADE
	`)
	if err != nil {
		t.Fatalf("truncate tables: %v", err)
	}
	return pool
}

func TestResolver_SnapshotImmutabilityAndKillSwitch(t *testing.T) {
	pool := openGatewayTestPool(t)
	ctx := context.Background()

	cpStore := controlplane.NewPostgresStore(pool)
	cpSvc := controlplane.NewService(cpStore)
	onboard, err := cpSvc.OnboardDeveloper(ctx, controlplane.OnboardInput{
		Email:         "gateway-test@zel.dev",
		Name:          "Gateway Tester",
		WorkspaceSlug: "gateway-test-ws",
		WorkspaceName: "Gateway Test WS",
	})
	if err != nil {
		t.Fatalf("onboard: %v", err)
	}
	wsID := onboard.Workspace.ID
	devID := onboard.Developer.ID

	app, err := cpSvc.CreateApplication(ctx, wsID, devID, controlplane.CreateApplicationInput{
		Name:        "Hotels Service",
		Environment: "production",
	})
	if err != nil {
		t.Fatalf("create app: %v", err)
	}

	now := time.Now().UTC()
	_, err = cpStore.UpsertConnection(ctx, wsID, devID, controlplane.Connection{
		ID:            "conn_gateway_test",
		WorkspaceID:   wsID,
		ApplicationID: app.ID,
		Protocol:      "rest",
		Transport:     "http",
		BaseURL:       "https://api.hotels.example.com",
		NetworkMode:   "public",
		AuthType:      "none",
		AuthConfig:    map[string]any{},
		HealthStatus:  "unknown",
		CreatedAt:     now,
		UpdatedAt:     now,
	})
	if err != nil {
		t.Fatalf("upsert connection: %v", err)
	}

	capID := "cap_test_search_hotels"
	_, err = pool.Exec(ctx, `
		INSERT INTO capabilities (
			id, workspace_id, application_id, name, description, source_protocol,
			execution_mapping, input_schema, required_permissions, risk_level,
			confirmation_required, timeout_ms, enabled, status, created_at, updated_at
		) VALUES (
			$1, $2, $3, 'search_hotels', 'Search hotels', 'rest',
			'{"method":"GET","path":"/hotels/search"}'::jsonb,
			'{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}'::jsonb,
			'[]'::jsonb, 'low', FALSE, 15000, FALSE, 'draft', $4, $4
		)
	`, capID, wsID, app.ID, now)
	if err != nil {
		t.Fatalf("insert capability: %v", err)
	}

	resolver := gateway.NewResolver(pool)

	// 1. Unpublished app rejects ModeLive, but ModeTest succeeds for developer testing.
	if _, err := resolver.Resolve(ctx, gateway.ResolveRequest{
		WorkspaceID:  wsID,
		CapabilityID: capID,
		Mode:         gateway.ModeLive,
	}); err != gateway.ErrNotPublished {
		t.Fatalf("expected ErrNotPublished before publish, got %v", err)
	}

	testTarget, err := resolver.Resolve(ctx, gateway.ResolveRequest{
		WorkspaceID:  wsID,
		CapabilityID: capID,
		Mode:         gateway.ModeTest,
	})
	if err != nil {
		t.Fatalf("expected ModeTest to resolve draft capability, got %v", err)
	}
	if testTarget.Capability.Name != "search_hotels" {
		t.Fatalf("unexpected test capability name: %s", testTarget.Capability.Name)
	}

	// 2. Enable capability and publish v1.
	enabled := true
	if _, err := cpSvc.UpdateCapability(ctx, wsID, devID, capID, controlplane.UpdateCapabilityInput{
		Enabled: &enabled,
	}); err != nil {
		t.Fatalf("enable capability: %v", err)
	}
	if _, err := cpSvc.PublishApplication(ctx, wsID, devID, app.ID); err != nil {
		t.Fatalf("publish application: %v", err)
	}

	// 3. Mutate mutable timeout_ms on the draft row after publish; ModeLive must still read v1 snapshot (15000ms).
	newTimeout := 30000
	if _, err := cpSvc.UpdateCapability(ctx, wsID, devID, capID, controlplane.UpdateCapabilityInput{
		TimeoutMs: &newTimeout,
	}); err != nil {
		t.Fatalf("update draft timeout: %v", err)
	}

	liveTarget, err := resolver.Resolve(ctx, gateway.ResolveRequest{
		WorkspaceID:  wsID,
		CapabilityID: capID,
		Mode:         gateway.ModeLive,
	})
	if err != nil {
		t.Fatalf("resolve live target: %v", err)
	}
	if liveTarget.Capability.TimeoutMs != capability.DefaultTimeoutMs {
		t.Fatalf("expected frozen v1 timeout %d, got %d", capability.DefaultTimeoutMs, liveTarget.Capability.TimeoutMs)
	}

	// 4. Disabling the capability immediately blocks ModeLive (kill switch).
	disabled := false
	if _, err := cpSvc.UpdateCapability(ctx, wsID, devID, capID, controlplane.UpdateCapabilityInput{
		Enabled: &disabled,
	}); err != nil {
		t.Fatalf("disable capability: %v", err)
	}
	if _, err := resolver.Resolve(ctx, gateway.ResolveRequest{
		WorkspaceID:  wsID,
		CapabilityID: capID,
		Mode:         gateway.ModeLive,
	}); err != gateway.ErrCapabilityDisabled {
		t.Fatalf("expected ErrCapabilityDisabled after kill-switch, got %v", err)
	}
}
