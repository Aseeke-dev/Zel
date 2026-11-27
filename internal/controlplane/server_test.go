//go:build integration

package controlplane_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"zel/internal/controlplane"
	"zel/internal/database"
	"zel/internal/middleware"

	"github.com/jackc/pgx/v5/pgxpool"
)

const defaultTestDatabaseURL = "postgres://zel:zel_dev_password@localhost:5434/zel_test?sslmode=disable"

// setupTestServer connects to PostgreSQL (zel_test), applies embedded migrations,
// truncates all tables for a clean slate, and boots the full HTTP server stack.
func setupTestServer(t *testing.T) (*httptest.Server, *pgxpool.Pool) {
	t.Helper()

	ctx := context.Background()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		dbURL = defaultTestDatabaseURL
	}

	pool, err := database.ConnectPool(ctx, dbURL)
	if err != nil {
		t.Fatalf("connect test postgres (%s): %v — is docker compose running?", dbURL, err)
	}
	t.Cleanup(pool.Close)

	if err := database.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("run test migrations: %v", err)
	}

	// Wipe all test records before each test so every test case runs in isolation.
	_, err = pool.Exec(ctx, `
		TRUNCATE TABLE
			deployments,
			application_components,
			application_versions,
			application_members,
			applications,
			api_keys,
			workspace_members,
			workspaces,
			developers
		CASCADE
	`)
	if err != nil {
		t.Fatalf("truncate test tables: %v", err)
	}

	store := controlplane.NewPostgresStore(pool)
	svc := controlplane.NewService(store)
	rateLimiter := middleware.NewTenantRateLimiter()

	authMiddleware := middleware.TenantAuth(svc)
	protect := func(next http.Handler) http.Handler {
		return authMiddleware(rateLimiter.Middleware(next))
	}

	mux := http.NewServeMux()
	handler := controlplane.NewHandler(svc, rateLimiter)
	handler.RegisterRoutes(mux, protect)

	ts := httptest.NewServer(middleware.RequestID(mux))
	t.Cleanup(ts.Close)
	return ts, pool
}

func doJSON(t *testing.T, client *http.Client, method, url, token string, headers map[string]string, body any) (*http.Response, map[string]any) {
	t.Helper()

	var reqBody *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		reqBody = bytes.NewReader(raw)
	} else {
		reqBody = bytes.NewReader(nil)
	}

	req, err := http.NewRequest(method, url, reqBody)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("execute request %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()

	var parsed map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&parsed)
	return resp, parsed
}

func doRawJSON(t *testing.T, client *http.Client, method, url, token, contentType, body string) (*http.Response, map[string]any) {
	t.Helper()

	req, err := http.NewRequest(method, url, bytes.NewBufferString(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", contentType)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("execute request %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()

	var parsed map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&parsed)
	return resp, parsed
}

func onboardTenant(t *testing.T, ts *httptest.Server, email, name, slug string) (apiKey, workspaceID, devID string) {
	t.Helper()

	resp, data := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/developers", "", nil, map[string]string{
		"email":          email,
		"name":           name,
		"workspace_slug": slug,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created onboarding %s, got %d: %v", email, resp.StatusCode, data)
	}

	apiKey = data["api_key"].(string)
	ws := data["workspace"].(map[string]any)
	dev := data["developer"].(map[string]any)
	return apiKey, ws["id"].(string), dev["id"].(string)
}

func TestPostgresApplicationDescriptorEngineAndLifecycle(t *testing.T) {
	ts, _ := setupTestServer(t)
	key, _, _ := onboardTenant(t, ts, "descriptor@zel.dev", "Descriptor", "descriptor-ws")

	createResp, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", key, nil, map[string]string{
		"name": "NexaMarket",
	})
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating application, got %d: %v", createResp.StatusCode, app)
	}
	appID := app["id"].(string)

	validDescriptor := `apiVersion: platform.example/v1
application:
  name: NexaMarket
  description: AI-powered ecommerce platform
  version: 1.0.0
components:
  backend:
    type: compute
    runtime: python
    framework: fastapi
    port: 8000
  database:
    type: database
    engine: postgresql
interfaces:
  - protocol: rest
  - protocol: mcp
capabilities:
  - name: search_products
    description: Search available products
`

	lifecycleResp, lifecycle := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/lifecycle", key, nil, nil)
	if lifecycleResp.StatusCode != http.StatusOK || lifecycle["status"] != "created" {
		t.Fatalf("expected initial created lifecycle state, got status=%d body=%v", lifecycleResp.StatusCode, lifecycle)
	}

	validateResp, validated := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/manifest:validate", key, nil, map[string]string{
		"manifest_yaml": validDescriptor,
	})
	if validateResp.StatusCode != http.StatusOK || validated["valid"] != true {
		t.Fatalf("expected valid descriptor validation, got status=%d body=%v", validateResp.StatusCode, validated)
	}

	invalidDescriptor := `apiVersion: platform.example/v1
application:
  description: Missing required name
components:
  backend:
    type: compute
  database:
    type: database
    engine: mysql
interfaces:
  - protocol: graphql
`
	invalidResp, invalid := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/manifest:validate", key, nil, map[string]string{
		"manifest_yaml": invalidDescriptor,
	})
	if invalidResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid descriptor, got %d: %v", invalidResp.StatusCode, invalid)
	}
	invalidError, ok := invalid["error"].(map[string]any)
	if !ok || invalidError["code"] != "invalid_manifest" {
		t.Fatalf("expected invalid_manifest error, got %v", invalid)
	}
	details, ok := invalidError["details"].([]any)
	if !ok {
		t.Fatalf("expected field-level validation details, got %v", invalidError)
	}
	invalidFields := make(map[string]bool, len(details))
	for _, detail := range details {
		fieldError, ok := detail.(map[string]any)
		if ok {
			invalidFields[fieldError["field"].(string)] = true
		}
	}
	for _, field := range []string{"application.name", "components.backend.runtime", "components.database.engine", "interfaces[0].protocol"} {
		if !invalidFields[field] {
			t.Errorf("expected useful validation detail for %q, got %v", field, details)
		}
	}

	// Upload raw agent.yaml bytes, rather than only testing the JSON envelope.
	registerResp, registered := doRawJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/descriptor", key, "application/yaml", validDescriptor)
	if registerResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 registering descriptor, got %d: %v", registerResp.StatusCode, registered)
	}
	v1 := registered["version"].(map[string]any)
	v1ID := v1["id"].(string)
	if v1["version_number"].(float64) != 1 || v1["semantic_version"] != "1.0.0" {
		t.Fatalf("expected registered version 1.0.0 as version number 1, got %v", v1)
	}
	if registered["application"].(map[string]any)["status"] != "configured" {
		t.Fatalf("expected descriptor registration to configure app, got %v", registered["application"])
	}
	components := registered["components"].([]any)
	if len(components) != 2 {
		t.Fatalf("expected two registered components, got %v", components)
	}
	backend := components[0].(map[string]any)
	if backend["name"] != "backend" || backend["component_type"] != "compute" ||
		backend["runtime"] != "python" || backend["framework"] != "fastapi" {
		t.Fatalf("expected backend compute component to be registered from descriptor, got %v", backend)
	}
	database := components[1].(map[string]any)
	databaseConfig := database["config"].(map[string]any)
	if database["name"] != "database" || database["component_type"] != "database" ||
		databaseConfig["engine"] != "postgresql" {
		t.Fatalf("expected PostgreSQL database component to be registered from descriptor, got %v", database)
	}

	getV1Resp, getV1 := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/versions/"+v1ID+"/descriptor", key, nil, nil)
	if getV1Resp.StatusCode != http.StatusOK || getV1["manifest_yaml"] != validDescriptor {
		t.Fatalf("expected retrievable v1 descriptor snapshot, got status=%d body=%v", getV1Resp.StatusCode, getV1)
	}
	v1Components := getV1["components"].([]any)
	if len(v1Components) != 2 {
		t.Fatalf("expected v1 descriptor to include both components, got %v", v1Components)
	}

	transition := func(target, wantStatus string) map[string]any {
		t.Helper()
		resp, body := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/lifecycle", key, nil, map[string]string{
			"status": target,
		})
		if resp.StatusCode != http.StatusOK || body["status"] != wantStatus {
			t.Fatalf("expected lifecycle transition to %q, got status=%d body=%v", wantStatus, resp.StatusCode, body)
		}
		return body
	}
	transition("ready_for_deployment", "ready_for_deployment")
	transition("deployed", "deployed")

	updatedDescriptor := `apiVersion: platform.example/v1
application:
  name: NexaMarket
  description: AI-powered ecommerce platform, updated
  version: 1.1.0
components:
  backend:
    type: compute
    runtime: python
    framework: fastapi
    port: 8080
  database:
    type: database
    engine: postgresql
interfaces:
  - protocol: rest
  - protocol: mcp
capabilities:
  - name: search_products
    description: Search available products
`
	updateResp, updated := doRawJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/descriptor", key, "application/yaml", updatedDescriptor)
	if updateResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 registering updated descriptor, got %d: %v", updateResp.StatusCode, updated)
	}
	v2 := updated["version"].(map[string]any)
	v2ID := v2["id"].(string)
	if v2["version_number"].(float64) != 2 || v2["semantic_version"] != "1.1.0" {
		t.Fatalf("expected updated descriptor to create version 2 (1.1.0), got %v", v2)
	}
	if updated["application"].(map[string]any)["status"] != "configured" {
		t.Fatalf("expected new descriptor to return lifecycle to configured, got %v", updated["application"])
	}

	latestResp, latest := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/descriptor", key, nil, nil)
	if latestResp.StatusCode != http.StatusOK ||
		latest["version"].(map[string]any)["id"] != v2ID ||
		latest["manifest_yaml"] != updatedDescriptor {
		t.Fatalf("expected latest descriptor to be v2, got status=%d body=%v", latestResp.StatusCode, latest)
	}
	oldResp, old := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/versions/"+v1ID+"/descriptor", key, nil, nil)
	if oldResp.StatusCode != http.StatusOK || old["manifest_yaml"] != validDescriptor ||
		old["version"].(map[string]any)["semantic_version"] != "1.0.0" {
		t.Fatalf("expected v1 descriptor to remain unchanged, got status=%d body=%v", oldResp.StatusCode, old)
	}

	illegalResp, illegal := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/lifecycle", key, nil, map[string]string{
		"status": "deployed",
	})
	if illegalResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected invalid configured-to-deployed transition to return 400, got %d: %v", illegalResp.StatusCode, illegal)
	}
	transition("ready_for_deployment", "ready_for_deployment")
	transition("deployed", "deployed")
	transition("suspended", "suspended")
	transition("deployed", "deployed")
	transition("failed", "failed")
	transition("configured", "configured")
	transition("deleted", "deleted")

	deletedResp, deleted := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/lifecycle", key, nil, map[string]string{
		"status": "configured",
	})
	if deletedResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected deleted lifecycle state to be terminal, got %d: %v", deletedResp.StatusCode, deleted)
	}
}

func TestPostgresOnboardingAndCrossTenantIsolation(t *testing.T) {
	ts, _ := setupTestServer(t)

	keyA, _, devAID := onboardTenant(t, ts, "alice@alpha.dev", "Alice", "alpha-org")
	keyB, _, _ := onboardTenant(t, ts, "bob@beta.dev", "Bob", "beta-org")

	// 1. Transactional application creation automatically assigns Alice as application owner.
	createResp, appA := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", keyA, nil, map[string]string{
		"name":        "NexaMarket",
		"description": "AI-powered ecommerce backend",
		"environment": "production",
	})
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %v", createResp.StatusCode, appA)
	}
	appAID := appA["id"].(string)

	// Verify Alice appears in application_members as owner.
	membersResp, membersData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appAID+"/members", keyA, nil, nil)
	if membersResp.StatusCode != http.StatusOK || membersData["count"].(float64) != 1 {
		t.Fatalf("expected 1 initial owner member, got status=%d data=%v", membersResp.StatusCode, membersData)
	}
	firstMember := membersData["members"].([]any)[0].(map[string]any)
	if firstMember["developer_id"] != devAID || firstMember["role"] != "owner" {
		t.Fatalf("expected creator %s to be owner, got %v", devAID, firstMember)
	}

	// 2. Spoofing another developer's ID in request payload must be rejected by strict JSON decoding.
	spoofResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", keyA, nil, map[string]string{
		"name":       "SpoofApp",
		"created_by": "dev_someone_else",
	})
	if spoofResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on unknown/spoofed field, got %d", spoofResp.StatusCode)
	}

	// 3. Cross-tenant isolation: Tenant B gets 404 on Tenant A's app.
	getResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appAID, keyB, nil, nil)
	if getResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant GET, got %d", getResp.StatusCode)
	}
}

func TestApplicationMembershipRBACAndOwnerFiltering(t *testing.T) {
	ts, pool := setupTestServer(t)

	aliceKey, alphaWsID, aliceID := onboardTenant(t, ts, "alice@team.dev", "Alice", "team-alpha")
	bobKey, _, bobID := onboardTenant(t, ts, "bob@team.dev", "Bob", "team-bob")
	_, _, outsiderID := onboardTenant(t, ts, "charlie@outside.dev", "Charlie", "outside-org")

	// Add Bob to Alice's workspace so both developers share the same tenant workspace.
	_, err := pool.Exec(context.Background(), `
		INSERT INTO workspace_members (workspace_id, developer_id, role)
		VALUES ($1, $2, 'member')
	`, alphaWsID, bobID)
	if err != nil {
		t.Fatalf("add bob to alpha workspace: %v", err)
	}

	// Alice creates an app inside team-alpha.
	_, appResp := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", aliceKey, nil, map[string]string{
		"name":        "CoreGateway",
		"environment": "staging",
	})
	appID := appResp["id"].(string)

	// 1. Even though Bob is in team-alpha workspace, he is NOT yet in application_members -> must get 404.
	bobBeforeResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID, bobKey, map[string]string{
		"X-Workspace-ID": alphaWsID,
	}, nil)
	if bobBeforeResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for workspace member without application membership, got %d", bobBeforeResp.StatusCode)
	}

	// 2. Adding an outsider not in team-alpha workspace must fail with 400 Bad Request.
	outsiderResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/members", aliceKey, nil, map[string]string{
		"developer_id": outsiderID,
		"role":         "viewer",
	})
	if outsiderResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when adding non-workspace developer, got %d", outsiderResp.StatusCode)
	}

	// 3. Alice adds Bob as a "viewer" on CoreGateway.
	addResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/members", aliceKey, nil, map[string]string{
		"developer_id": bobID,
		"role":         "viewer",
	})
	if addResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 adding Bob as viewer, got %d", addResp.StatusCode)
	}

	// Bob can now GET the app (200 OK), but cannot PATCH (403) or DELETE (403).
	bobGetResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID, bobKey, map[string]string{
		"X-Workspace-ID": alphaWsID,
	}, nil)
	if bobGetResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for viewer GET, got %d", bobGetResp.StatusCode)
	}

	bobPatchResp, _ := doJSON(t, ts.Client(), http.MethodPatch, ts.URL+"/v1/applications/"+appID, bobKey, map[string]string{
		"X-Workspace-ID": alphaWsID,
	}, map[string]string{"description": "Viewer edit"})
	if bobPatchResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for viewer PATCH, got %d", bobPatchResp.StatusCode)
	}

	// 4. Owner filtering: Bob creates his own app inside team-alpha; filter ?owner=me returns only owned apps.
	doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", bobKey, map[string]string{
		"X-Workspace-ID": alphaWsID,
	}, map[string]string{"name": "BobSideProject"})

	// Bob sees 2 apps total in team-alpha (CoreGateway as viewer + BobSideProject as owner),
	// but ?owner=me returns only 1 app (BobSideProject).
	allBobResp, allBobData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications", bobKey, map[string]string{
		"X-Workspace-ID": alphaWsID,
	}, nil)
	if allBobResp.StatusCode != http.StatusOK || allBobData["count"].(float64) != 2 {
		t.Fatalf("expected Bob to see 2 total apps, got %v", allBobData)
	}

	ownedBobResp, ownedBobData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications?owner=me", bobKey, map[string]string{
		"X-Workspace-ID": alphaWsID,
	}, nil)
	if ownedBobResp.StatusCode != http.StatusOK || ownedBobData["count"].(float64) != 1 {
		t.Fatalf("expected ?owner=me to return 1 app for Bob, got %v", ownedBobData)
	}

	// Filtering by Alice's explicit ID returns CoreGateway.
	aliceOwnedResp, aliceOwnedData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications?owner="+aliceID, bobKey, map[string]string{
		"X-Workspace-ID": alphaWsID,
	}, nil)
	if aliceOwnedResp.StatusCode != http.StatusOK || aliceOwnedData["count"].(float64) != 1 {
		t.Fatalf("expected ?owner=%s to return 1 app, got %v", aliceID, aliceOwnedData)
	}

	// 5. Removing sole owner must fail with 400 Bad Request.
	removeOwnerResp, _ := doJSON(t, ts.Client(), http.MethodDelete, ts.URL+"/v1/applications/"+appID+"/members/"+aliceID, aliceKey, nil, nil)
	if removeOwnerResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 removing sole owner, got %d", removeOwnerResp.StatusCode)
	}
}

func TestImmutableVersionsComponentsAndDeployments(t *testing.T) {
	ts, _ := setupTestServer(t)

	key, _, _ := onboardTenant(t, ts, "builder@zel.dev", "Builder", "builder-ws")

	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", key, nil, map[string]string{
		"name":        "NexaMarket",
		"environment": "development",
	})
	appID := app["id"].(string)

	// 1. Create Version 1 (server assigns version_number = 1).
	v1Resp, v1 := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/versions", key, nil, map[string]string{
		"semantic_version": "1.0.0",
		"manifest_yaml":    "application:\n  name: NexaMarket\n  version: 1.0.0\n",
	})
	if v1Resp.StatusCode != http.StatusCreated || v1["version_number"].(float64) != 1 {
		t.Fatalf("expected version_number 1, got status=%d body=%v", v1Resp.StatusCode, v1)
	}
	v1ID := v1["id"].(string)

	// 2. Register backend and database components under Version 1.
	backendResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/versions/"+v1ID+"/components", key, nil, map[string]any{
		"name":           "api-server",
		"component_type": "backend",
		"runtime":        "python",
		"framework":      "fastapi",
		"config":         map[string]any{"port": 8000},
	})
	if backendResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 registering backend component, got %d", backendResp.StatusCode)
	}

	dbResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/versions/"+v1ID+"/components", key, nil, map[string]any{
		"name":           "primary-db",
		"component_type": "database",
		"runtime":        "postgresql",
		"config":         map[string]any{"version": "17"},
	})
	if dbResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 registering database component, got %d", dbResp.StatusCode)
	}

	// Verify both components are grouped under Version 1.
	compListResp, compList := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/versions/"+v1ID+"/components", key, nil, nil)
	if compListResp.StatusCode != http.StatusOK || compList["count"].(float64) != 2 {
		t.Fatalf("expected 2 registered components on v1, got %v", compList)
	}

	// 3. Create Version 2 -> must increment to version_number = 2 without overwriting Version 1.
	v2Resp, v2 := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/versions", key, nil, map[string]string{
		"semantic_version": "1.1.0",
		"manifest_yaml":    "application:\n  name: NexaMarket\n  version: 1.1.0\n",
	})
	if v2Resp.StatusCode != http.StatusCreated || v2["version_number"].(float64) != 2 {
		t.Fatalf("expected version_number 2, got status=%d body=%v", v2Resp.StatusCode, v2)
	}

	// Confirm Version 1 still exists untouched.
	v1CheckResp, v1Check := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/versions/"+v1ID, key, nil, nil)
	if v1CheckResp.StatusCode != http.StatusOK || v1Check["semantic_version"] != "1.0.0" {
		t.Fatalf("expected v1 to remain immutable, got %v", v1Check)
	}

	// 4. Trigger a deployment targeting Version 1 -> returns 202 Accepted with status "queued".
	depResp, dep := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/deployments", key, nil, map[string]string{
		"version_id": v1ID,
	})
	if depResp.StatusCode != http.StatusAccepted || dep["status"] != "queued" {
		t.Fatalf("expected 202 Accepted with status queued, got status=%d body=%v", depResp.StatusCode, dep)
	}
	depID := dep["id"].(string)

	// Retrieve deployment record directly by ID.
	getDepResp, getDep := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/deployments/"+depID, key, nil, nil)
	if getDepResp.StatusCode != http.StatusOK || getDep["version_id"] != v1ID {
		t.Fatalf("expected deployment lookup to return version %s, got %v", v1ID, getDep)
	}
}

func TestPostgresQuotasRateLimitingAndCascadeOffboarding(t *testing.T) {
	ts, _ := setupTestServer(t)

	noisyKey, _, _ := onboardTenant(t, ts, "noisy@spam.dev", "Noisy", "noisy-ws")
	quietKey, _, _ := onboardTenant(t, ts, "quiet@clean.dev", "Quiet", "quiet-ws")

	// Enforce MaxApplications = 5 quota in PostgreSQL.
	for i := 1; i <= 5; i++ {
		resp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", noisyKey, nil, map[string]string{
			"name": fmt.Sprintf("App-%d", i),
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("expected 201 for app %d, got %d", i, resp.StatusCode)
		}
	}

	overQuotaResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", noisyKey, nil, map[string]string{
		"name": "App-6-Blocked",
	})
	if overQuotaResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 6th app, got %d", overQuotaResp.StatusCode)
	}

	// Exhaust noisy tenant's burst bucket while quiet tenant stays unaffected.
	throttled := false
	for i := 0; i < 30; i++ {
		resp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications", noisyKey, nil, nil)
		if resp.StatusCode == http.StatusTooManyRequests {
			throttled = true
			break
		}
	}
	if !throttled {
		t.Fatal("expected noisy tenant to be rate limited with 429")
	}

	quietResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications", quietKey, nil, nil)
	if quietResp.StatusCode != http.StatusOK {
		t.Fatalf("expected quiet tenant to receive 200 OK, got %d", quietResp.StatusCode)
	}

	// Cascading offboarding wipes workspace, apps, and API keys in PostgreSQL.
	delResp, _ := doJSON(t, ts.Client(), http.MethodDelete, ts.URL+"/v1/workspaces/current", quietKey, nil, nil)
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 No Content on offboarding, got %d", delResp.StatusCode)
	}

	afterResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications", quietKey, nil, nil)
	if afterResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized after cascading delete, got %d", afterResp.StatusCode)
	}
}
