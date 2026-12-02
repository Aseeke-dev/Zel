package registry_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"zel/internal/controlplane"
	"zel/internal/database"
	"zel/internal/middleware"
	"zel/internal/netguard"
	"zel/internal/registry"
	"zel/internal/vault"
)

const defaultRegistryTestDBURL = "postgres://zel:zel_dev_password@localhost:5434/zel_test?sslmode=disable"
const testRegistryEncKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestTenantDiscoveryRegistryFilteringAndIsolation(t *testing.T) {
	ctx := context.Background()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		dbURL = defaultRegistryTestDBURL
	}

	pool, err := database.ConnectPool(ctx, dbURL)
	if err != nil {
		t.Fatalf("connect test postgres: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := database.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	_, err = pool.Exec(ctx, `
		TRUNCATE TABLE
			audit_events, capabilities, connections, credentials,
			application_versions, application_members, applications,
			api_keys, workspace_members, workspaces, developers
		CASCADE
	`)
	if err != nil {
		t.Fatalf("truncate tables: %v", err)
	}

	cipher, err := vault.NewCipherFromEnv(testRegistryEncKey)
	if err != nil {
		t.Fatalf("NewCipherFromEnv: %v", err)
	}

	cpStore := controlplane.NewPostgresStore(pool)
	cpSvc := controlplane.NewService(cpStore)
	cpSvc.ConfigureInteroperability(vault.NewService(pool, cipher), netguard.Options{
		AllowHTTP:            true,
		AllowPrivateNetworks: true,
	})

	rl := middleware.NewTenantRateLimiter()
	auth := middleware.TenantAuth(cpSvc)
	protect := func(next http.Handler) http.Handler {
		return auth(rl.Middleware(next))
	}

	mux := http.NewServeMux()
	controlplane.NewHandler(cpSvc, rl).RegisterRoutes(mux, protect)
	registry.NewHandler(registry.NewService(pool)).RegisterRoutes(mux, protect)

	ts := httptest.NewServer(middleware.RequestID(mux))
	t.Cleanup(ts.Close)

	// Onboard two separate tenants
	tenantA, err := cpSvc.OnboardDeveloper(ctx, controlplane.OnboardInput{
		Email:         "reg-a@zel.dev",
		Name:          "Reg Tenant A",
		WorkspaceSlug: "reg-ws-a",
	})
	if err != nil {
		t.Fatalf("onboard tenant A: %v", err)
	}
	tenantB, err := cpSvc.OnboardDeveloper(ctx, controlplane.OnboardInput{
		Email:         "reg-b@zel.dev",
		Name:          "Reg Tenant B",
		WorkspaceSlug: "reg-ws-b",
	})
	if err != nil {
		t.Fatalf("onboard tenant B: %v", err)
	}

	// Tenant A creates an app, stores a secret, imports OpenAPI, approves 1 tool, and publishes
	appA, err := cpSvc.CreateApplication(ctx, tenantA.Workspace.ID, tenantA.Developer.ID, controlplane.CreateApplicationInput{
		Name:        "Flight Search API",
		Description: "Commercial flight search and booking service",
		Environment: "production",
	})
	if err != nil {
		t.Fatalf("create app A: %v", err)
	}

	const rawAPIKey = "sk_live_registry_never_expose_9900"
	cred, err := cpSvc.StoreApplicationCredential(ctx, tenantA.Workspace.ID, tenantA.Developer.ID, appA.ID, controlplane.StoreCredentialRequest{
		CredentialType: vault.TypeAPIKey,
		Secret:         vault.SecretPayload{APIKey: rawAPIKey},
	})
	if err != nil {
		t.Fatalf("store credential: %v", err)
	}

	_, err = cpSvc.ConfigureConnection(ctx, tenantA.Workspace.ID, tenantA.Developer.ID, appA.ID, controlplane.ConfigureConnectionInput{
		Protocol:     "rest",
		BaseURL:      "https://flights.example.com/v1",
		AuthType:     "api_key",
		CredentialID: cred.ID,
	})
	if err != nil {
		t.Fatalf("configure connection: %v", err)
	}

	specYAML := `
openapi: 3.0.3
info:
  title: Flight API
  version: 1.0.0
paths:
  /flights:
    get:
      operationId: search_flights
      summary: Search commercial flights
      responses:
        "200":
          description: ok
  /bookings/{id}:
    delete:
      operationId: cancel_flight
      summary: Cancel a flight reservation
      responses:
        "204":
          description: cancelled
`
	impRes, err := cpSvc.ImportOpenAPI(ctx, tenantA.Workspace.ID, tenantA.Developer.ID, appA.ID, []byte(specYAML))
	if err != nil {
		t.Fatalf("import openapi: %v", err)
	}

	enabledTrue := true
	for _, c := range impRes.Capabilities {
		if c.Name == "search_flights" {
			if _, err := cpSvc.UpdateCapability(ctx, tenantA.Workspace.ID, tenantA.Developer.ID, c.ID, controlplane.UpdateCapabilityInput{
				Enabled: &enabledTrue,
			}); err != nil {
				t.Fatalf("enable search_flights: %v", err)
			}
		}
	}

	if _, err := cpSvc.PublishApplication(ctx, tenantA.Workspace.ID, tenantA.Developer.ID, appA.ID); err != nil {
		t.Fatalf("publish app A: %v", err)
	}

	getJSON := func(apiKey, path string) ([]byte, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+apiKey)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s returned HTTP %d: %s", path, resp.StatusCode, buf.String())
		}
		var out map[string]any
		_ = json.Unmarshal(buf.Bytes(), &out)
		return buf.Bytes(), out
	}

	// 1. Tenant A default registry capabilities returns only published, enabled `search_flights` with zero secrets
	rawCaps, capsData := getJSON(tenantA.APIKey, "/v1/registry/capabilities")
	if bytes.Contains(rawCaps, []byte(rawAPIKey)) {
		t.Fatalf("raw API key leaked in registry response: %s", string(rawCaps))
	}
	if int(capsData["count"].(float64)) != 1 {
		t.Fatalf("expected 1 enabled registry capability, got %v", capsData)
	}
	capItem := capsData["capabilities"].([]any)[0].(map[string]any)
	if capItem["name"] != "search_flights" || capItem["target"] != "GET /flights" || int(capItem["version_number"].(float64)) != 1 {
		t.Fatalf("unexpected registry capability payload: %v", capItem)
	}

	// 2. Filtering by ?enabled=false returns the unapproved `cancel_flight` draft
	_, disabledData := getJSON(tenantA.APIKey, "/v1/registry/capabilities?enabled=false&risk_level=high")
	if int(disabledData["count"].(float64)) != 1 {
		t.Fatalf("expected 1 disabled high-risk capability, got %v", disabledData)
	}

	// 3. Search & protocol filtering on /v1/registry/applications
	_, appsData := getJSON(tenantA.APIKey, "/v1/registry/applications?protocol=rest&q=Flight")
	if int(appsData["count"].(float64)) != 1 {
		t.Fatalf("expected 1 published REST app matching 'Flight', got %v", appsData)
	}

	// 4. Tenant B sees zero applications and zero capabilities from Tenant A
	_, tenantBCaps := getJSON(tenantB.APIKey, "/v1/registry/capabilities?enabled=all")
	if int(tenantBCaps["count"].(float64)) != 0 {
		t.Fatalf("expected strict tenant isolation for Tenant B, got %v", tenantBCaps)
	}
}
