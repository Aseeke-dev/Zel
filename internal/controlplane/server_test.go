package controlplane_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"zel/internal/controlplane"
	"zel/internal/database"
	"zel/internal/middleware"

	"github.com/jackc/pgx/v5/pgxpool"
)

const defaultTestDatabaseURL = "postgres://zel:zel_dev_password@localhost:5434/zel_test?sslmode=disable"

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

	_, err = pool.Exec(ctx, `
		TRUNCATE TABLE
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

func doRaw(t *testing.T, client *http.Client, method, url, token, contentType string, headers map[string]string, body []byte) (*http.Response, []byte) {
	t.Helper()

	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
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

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return resp, respBytes
}

func doJSON(t *testing.T, client *http.Client, method, url, token string, headers map[string]string, body any) (*http.Response, map[string]any) {
	t.Helper()

	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
	}

	resp, respBytes := doRaw(t, client, method, url, token, "application/json", headers, raw)
	var parsed map[string]any
	if len(respBytes) > 0 {
		_ = json.Unmarshal(respBytes, &parsed)
	}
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

func TestPostgresOnboardingAndCrossTenantIsolation(t *testing.T) {
	ts, _ := setupTestServer(t)

	keyA, _, devAID := onboardTenant(t, ts, "alice@alpha.dev", "Alice", "alpha-org")
	keyB, _, _ := onboardTenant(t, ts, "bob@beta.dev", "Bob", "beta-org")

	createResp, appA := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", keyA, nil, map[string]string{
		"name":        "NexaMarket",
		"description": "AI-powered ecommerce backend",
		"environment": "production",
	})
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %v", createResp.StatusCode, appA)
	}
	if appA["status"] != "draft" {
		t.Fatalf("expected initial application status 'draft', got %v", appA["status"])
	}
	appAID := appA["id"].(string)

	membersResp, membersData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appAID+"/members", keyA, nil, nil)
	if membersResp.StatusCode != http.StatusOK || membersData["count"].(float64) != 1 {
		t.Fatalf("expected 1 initial owner member, got status=%d data=%v", membersResp.StatusCode, membersData)
	}
	firstMember := membersData["members"].([]any)[0].(map[string]any)
	if firstMember["developer_id"] != devAID || firstMember["role"] != "owner" {
		t.Fatalf("expected creator %s to be owner, got %v", devAID, firstMember)
	}

	spoofResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", keyA, nil, map[string]string{
		"name":       "SpoofApp",
		"created_by": "dev_someone_else",
	})
	if spoofResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on unknown/spoofed field, got %d", spoofResp.StatusCode)
	}

	getResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appAID, keyB, nil, nil)
	if getResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant GET, got %d", getResp.StatusCode)
	}
}

func TestDescriptorEngineAndImmutableVersions(t *testing.T) {
	ts, _ := setupTestServer(t)

	key, _, _ := onboardTenant(t, ts, "ibrahim@zel.dev", "Ibrahim", "ibrahim-labs")

	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", key, nil, map[string]string{
		"name":        "NexaMarket",
		"description": "AI-powered ecommerce platform",
	})
	appID := app["id"].(string)

	invalidYAML := []byte(`
apiVersion: platform.example/v1
application:
  name: NexaMarket
components:
  database:
    type: database
    engine: mysql
interfaces:
  - protocol: graphql
`)
	badResp, badBody := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/manifest:validate", key, "application/yaml", nil, invalidYAML)
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on invalid agent.yaml, got %d: %s", badResp.StatusCode, string(badBody))
	}
	var errPayload map[string]any
	_ = json.Unmarshal(badBody, &errPayload)
	errObj := errPayload["error"].(map[string]any)
	if errObj["code"] != "invalid_manifest" {
		t.Fatalf("expected error code 'invalid_manifest', got %v", errObj["code"])
	}
	details := errObj["details"].([]any)
	if len(details) < 3 {
		t.Fatalf("expected at least 3 field-level validation errors, got %v", details)
	}

	v1YAML := []byte(`
apiVersion: platform.example/v1

application:
  name: NexaMarket
  description: AI-powered ecommerce platform
  version: 1.0.0

components:
  backend:
    type: compute
    runtime: python
    framework: fastapi

  database:
    type: database
    engine: postgresql

  media:
    type: storage
    access: private

capabilities:
  - name: search_products
    description: Search available products
`)
	regResp, regBytes := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/descriptor", key, "application/yaml", nil, v1YAML)
	if regResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created registering descriptor, got %d: %s", regResp.StatusCode, string(regBytes))
	}

	var regData map[string]any
	_ = json.Unmarshal(regBytes, &regData)

	updatedApp := regData["application"].(map[string]any)
	if updatedApp["status"] != "configured" {
		t.Fatalf("expected app status to advance to 'configured', got %v", updatedApp["status"])
	}

	v1 := regData["version"].(map[string]any)
	if v1["version_number"].(float64) != 1 || v1["semantic_version"] != "1.0.0" {
		t.Fatalf("expected version 1 (1.0.0), got %v", v1)
	}
	v1ID := v1["id"].(string)

	ifaces := v1["interfaces"].([]any)
	if len(ifaces) != 2 {
		t.Fatalf("expected interfaces to default to [rest, mcp], got %v", ifaces)
	}

	getJSONResp, getJSONData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/descriptor", key, nil, nil)
	if getJSONResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK retrieving JSON descriptor, got %d", getJSONResp.StatusCode)
	}
	if !strings.Contains(getJSONData["manifest_yaml"].(string), "search_products") {
		t.Fatalf("expected stored manifest_yaml to contain search_products")
	}

	getYAMLResp, getYAMLBytes := doRaw(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/descriptor?format=yaml", key, "", nil, nil)
	if getYAMLResp.StatusCode != http.StatusOK || !strings.Contains(string(getYAMLBytes), "name: NexaMarket") {
		t.Fatalf("expected 200 OK with raw YAML descriptor, got status=%d body=%s", getYAMLResp.StatusCode, string(getYAMLBytes))
	}

	v2YAML := []byte(`
apiVersion: zel.dev/v1

application:
  name: NexaMarket
  description: AI-powered ecommerce platform v2
  version: 1.1.0

components:
  backend:
    type: compute
    runtime: python
    framework: fastapi

  database:
    type: database
    engine: postgresql

capabilities:
  - name: search_products
    description: Search available products
  - name: create_order
    description: Place a customer order
`)
	regV2Resp, regV2Bytes := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/descriptor", key, "application/yaml", nil, v2YAML)
	if regV2Resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created registering v2 descriptor, got %d: %s", regV2Resp.StatusCode, string(regV2Bytes))
	}
	var regV2Data map[string]any
	_ = json.Unmarshal(regV2Bytes, &regV2Data)
	v2 := regV2Data["version"].(map[string]any)
	if v2["version_number"].(float64) != 2 || v2["semantic_version"] != "1.1.0" {
		t.Fatalf("expected version 2 (1.1.0), got %v", v2)
	}

	v1HistResp, v1HistData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/versions/"+v1ID+"/descriptor", key, nil, nil)
	if v1HistResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK fetching historical v1 descriptor, got %d", v1HistResp.StatusCode)
	}
	v1HistVer := v1HistData["version"].(map[string]any)
	v1HistCaps := v1HistVer["capabilities"].([]any)
	if v1HistVer["semantic_version"] != "1.0.0" || len(v1HistCaps) != 1 {
		t.Fatalf("expected Version 1 snapshot to remain immutable, got version=%v", v1HistVer)
	}
}

func TestApplicationLifecycleStateMachineEndToEnd(t *testing.T) {
	ts, _ := setupTestServer(t)

	key, _, _ := onboardTenant(t, ts, "ops@zel.dev", "Operator", "ops-ws")

	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", key, nil, map[string]string{
		"name": "LifecycleApp",
	})
	appID := app["id"].(string)

	illegalResp, illegalData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/lifecycle", key, nil, map[string]string{
		"status": "published",
	})
	if illegalResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on draft -> published jump, got %d: %v", illegalResp.StatusCode, illegalData)
	}

	validYAML := []byte(`
apiVersion: zel.dev/v1
application:
  name: LifecycleApp
components:
  api:
    type: compute
    runtime: go
`)
	regResp, _ := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/descriptor", key, "application/yaml", nil, validYAML)
	if regResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created registering descriptor, got %d", regResp.StatusCode)
	}

	validProgression := []string{"configured", "published", "disabled"}
	for _, nextState := range validProgression {
		resp, stateData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/lifecycle", key, nil, map[string]string{
			"status": nextState,
		})
		if resp.StatusCode != http.StatusOK || stateData["status"] != nextState {
			t.Fatalf("expected transition to %q to succeed, got status=%d body=%v", nextState, resp.StatusCode, stateData)
		}
	}

	afterDeleteResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/lifecycle", key, nil, map[string]string{
		"status": "configured",
	})
	if afterDeleteResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request transitioning out of terminal 'disabled' state, got %d", afterDeleteResp.StatusCode)
	}

	listResp, listData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications", key, nil, nil)
	if listResp.StatusCode != http.StatusOK || listData["count"].(float64) != 1 {
		t.Fatalf("expected disabled app to remain visible in default list, got %v", listData)
	}

	delListResp, delListData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications?status=disabled", key, nil, nil)
	if delListResp.StatusCode != http.StatusOK || delListData["count"].(float64) != 1 {
		t.Fatalf("expected ?status=disabled to return 1 app, got %v", delListData)
	}
}

func TestApplicationMembershipRBACAndOwnerFiltering(t *testing.T) {
	ts, pool := setupTestServer(t)

	aliceKey, alphaWsID, aliceID := onboardTenant(t, ts, "alice@team.dev", "Alice", "team-alpha")
	bobKey, _, bobID := onboardTenant(t, ts, "bob@team.dev", "Bob", "team-bob")
	_, _, outsiderID := onboardTenant(t, ts, "charlie@outside.dev", "Charlie", "outside-org")

	_, err := pool.Exec(context.Background(), `
		INSERT INTO workspace_members (workspace_id, developer_id, role)
		VALUES ($1, $2, 'member')
	`, alphaWsID, bobID)
	if err != nil {
		t.Fatalf("add bob to alpha workspace: %v", err)
	}

	_, appResp := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", aliceKey, nil, map[string]string{
		"name":        "CoreGateway",
		"environment": "staging",
	})
	appID := appResp["id"].(string)

	bobBeforeResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID, bobKey, map[string]string{
		"X-Workspace-ID": alphaWsID,
	}, nil)
	if bobBeforeResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for workspace member without application membership, got %d", bobBeforeResp.StatusCode)
	}

	outsiderResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/members", aliceKey, nil, map[string]string{
		"developer_id": outsiderID,
		"role":         "viewer",
	})
	if outsiderResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when adding non-workspace developer, got %d", outsiderResp.StatusCode)
	}

	addResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/members", aliceKey, nil, map[string]string{
		"developer_id": bobID,
		"role":         "viewer",
	})
	if addResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 adding Bob as viewer, got %d", addResp.StatusCode)
	}

	viewerYAML := []byte("apiVersion: zel.dev/v1\napplication:\n  name: Hack\ncomponents:\n  api:\n    type: compute\n    runtime: go\n")
	viewerDescResp, _ := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/descriptor", bobKey, "application/yaml", map[string]string{
		"X-Workspace-ID": alphaWsID,
	}, viewerYAML)
	if viewerDescResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for viewer registering descriptor, got %d", viewerDescResp.StatusCode)
	}

	doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", bobKey, map[string]string{
		"X-Workspace-ID": alphaWsID,
	}, map[string]string{"name": "BobSideProject"})

	ownedBobResp, ownedBobData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications?owner=me", bobKey, map[string]string{
		"X-Workspace-ID": alphaWsID,
	}, nil)
	if ownedBobResp.StatusCode != http.StatusOK || ownedBobData["count"].(float64) != 1 {
		t.Fatalf("expected ?owner=me to return 1 app for Bob, got %v", ownedBobData)
	}

	removeOwnerResp, _ := doJSON(t, ts.Client(), http.MethodDelete, ts.URL+"/v1/applications/"+appID+"/members/"+aliceID, aliceKey, nil, nil)
	if removeOwnerResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 removing sole owner, got %d", removeOwnerResp.StatusCode)
	}
}

func TestPostgresQuotasRateLimitingAndCascadeOffboarding(t *testing.T) {
	ts, _ := setupTestServer(t)

	noisyKey, _, _ := onboardTenant(t, ts, "noisy@spam.dev", "Noisy", "noisy-ws")
	quietKey, _, _ := onboardTenant(t, ts, "quiet@clean.dev", "Quiet", "quiet-ws")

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

	delResp, _ := doJSON(t, ts.Client(), http.MethodDelete, ts.URL+"/v1/workspaces/current", quietKey, nil, nil)
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 No Content on offboarding, got %d", delResp.StatusCode)
	}

	afterResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications", quietKey, nil, nil)
	if afterResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized after cascading delete, got %d", afterResp.StatusCode)
	}
}

func TestLegacyDeploymentAndComponentRoutesAreRemoved(t *testing.T) {
	ts, _ := setupTestServer(t)

	key, _, _ := onboardTenant(t, ts, "removed@zel.dev", "Removed", "removed-ws")
	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", key, nil, map[string]string{
		"name": "InteroperabilityApp",
	})
	appID := app["id"].(string)

	paths := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/v1/applications/" + appID + "/deployments"},
		{http.MethodGet, "/v1/applications/" + appID + "/deployments"},
		{http.MethodGet, "/v1/deployments/dep_removed"},
		{http.MethodGet, "/v1/applications/" + appID + "/components"},
		{http.MethodGet, "/v1/applications/" + appID + "/versions/ver_removed/components"},
	}
	for _, route := range paths {
		resp, _ := doJSON(t, ts.Client(), route.method, ts.URL+route.path, key, nil, nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("expected removed route %s %s to return 404, got %d", route.method, route.path, resp.StatusCode)
		}
	}
}
