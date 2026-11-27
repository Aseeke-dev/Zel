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
	"zel/internal/worker"

	"github.com/jackc/pgx/v5/pgxpool"
)

const defaultTestDatabaseURL = "postgres://zel:zel_dev_password@localhost:5434/zel_test?sslmode=disable"

func setupTestServer(t *testing.T) (*httptest.Server, *pgxpool.Pool, *worker.DeploymentWorker) {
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
			deployment_logs,
			deployment_jobs,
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

	provisioner := worker.NewSimulatedProvisioner(0)
	deploymentWorker := worker.NewDeploymentWorker(store, provisioner, worker.Config{
		WorkerID: "test-worker",
	}, nil)

	return ts, pool, deploymentWorker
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
	ts, _, _ := setupTestServer(t)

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
	if appA["status"] != "created" {
		t.Fatalf("expected initial application status 'created', got %v", appA["status"])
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
	ts, _, _ := setupTestServer(t)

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

	comps := regData["components"].([]any)
	if len(comps) != 3 {
		t.Fatalf("expected 3 registered components (backend, database, media), got %d", len(comps))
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
	v1HistComps := v1HistData["components"].([]any)
	if v1HistVer["semantic_version"] != "1.0.0" || len(v1HistCaps) != 1 || len(v1HistComps) != 3 {
		t.Fatalf("expected Version 1 snapshot to remain immutable, got version=%v comps=%d", v1HistVer, len(v1HistComps))
	}
}

func TestApplicationLifecycleStateMachineEndToEnd(t *testing.T) {
	ts, _, _ := setupTestServer(t)

	key, _, _ := onboardTenant(t, ts, "ops@zel.dev", "Operator", "ops-ws")

	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", key, nil, map[string]string{
		"name": "LifecycleApp",
	})
	appID := app["id"].(string)

	illegalResp, illegalData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/lifecycle", key, nil, map[string]string{
		"status": "deployed",
	})
	if illegalResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on created -> deployed jump, got %d: %v", illegalResp.StatusCode, illegalData)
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

	validProgression := []string{
		"ready_for_deployment",
		"deployed",
		"suspended",
		"deployed",
		"deleted",
	}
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
		t.Fatalf("expected 400 Bad Request transitioning out of terminal 'deleted' state, got %d", afterDeleteResp.StatusCode)
	}

	listResp, listData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications", key, nil, nil)
	if listResp.StatusCode != http.StatusOK || listData["count"].(float64) != 0 {
		t.Fatalf("expected deleted app to be hidden from default list, got %v", listData)
	}

	delListResp, delListData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications?status=deleted", key, nil, nil)
	if delListResp.StatusCode != http.StatusOK || delListData["count"].(float64) != 1 {
		t.Fatalf("expected ?status=deleted to return 1 app, got %v", delListData)
	}
}

func TestApplicationMembershipRBACAndOwnerFiltering(t *testing.T) {
	ts, pool, _ := setupTestServer(t)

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
	ts, _, _ := setupTestServer(t)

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

func TestAsyncDeploymentWorkflowIdempotencyAndLogs(t *testing.T) {
	ts, pool, w := setupTestServer(t)
	ctx := context.Background()

	ownerKey, _, _ := onboardTenant(t, ts, "founder@nexamarket.dev", "Ibrahim", "nexamarket-ws")
	otherKey, _, _ := onboardTenant(t, ts, "intruder@other.dev", "Eve", "other-ws")

	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", ownerKey, nil, map[string]string{
		"name":        "NexaMarket",
		"description": "AI-powered ecommerce application",
		"environment": "production",
	})
	appID := app["id"].(string)

	// 1. Deploying before uploading agent.yaml must be rejected with 400 Bad Request.
	earlyDeployResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/deployments", ownerKey, nil, nil)
	if earlyDeployResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request deploying unconfigured app, got %d", earlyDeployResp.StatusCode)
	}

	// 2. Upload agent.yaml -> validates manifest, creates immutable Version 1, registers 3 components.
	manifestYAML := []byte(`
apiVersion: zel.dev/v1

application:
  name: NexaMarket
  version: 1.0.0
  description: AI-powered ecommerce application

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

interfaces:
  - protocol: rest
  - protocol: mcp

capabilities:
  - name: search_products
    description: Search available products
`)
	descResp, descBytes := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/descriptor", ownerKey, "application/yaml", nil, manifestYAML)
	if descResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created uploading descriptor, got %d: %s", descResp.StatusCode, string(descBytes))
	}

	// 3. Request asynchronous deployment with Idempotency-Key -> returns 202 Accepted immediately in 'queued' state.
	idemHeaders := map[string]string{"Idempotency-Key": "deploy-nexamarket-v1"}
	depResp, depData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/deployments", ownerKey, idemHeaders, nil)
	if depResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted on deployment request, got %d: %v", depResp.StatusCode, depData)
	}
	depID := depData["id"].(string)
	if depData["status"] != "queued" {
		t.Fatalf("expected initial deployment status 'queued', got %v", depData["status"])
	}

	// 4. Replaying the same Idempotency-Key returns the exact same deployment without creating a duplicate job.
	replayResp, replayData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/deployments", ownerKey, idemHeaders, nil)
	if replayResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted on idempotent replay, got %d", replayResp.StatusCode)
	}
	if replayResp.Header.Get("X-Idempotent-Replay") != "true" {
		t.Fatalf("expected X-Idempotent-Replay: true header on replay")
	}
	if replayData["id"] != depID {
		t.Fatalf("expected idempotent replay to return original deployment %s, got %v", depID, replayData["id"])
	}

	var jobCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM deployment_jobs WHERE application_id = $1`, appID).Scan(&jobCount); err != nil {
		t.Fatalf("count deployment_jobs: %v", err)
	}
	if jobCount != 1 {
		t.Fatalf("expected exactly 1 queued job after idempotent replay, got %d", jobCount)
	}

	// 5. Cross-tenant isolation: another tenant cannot view the deployment or its logs.
	crossDepResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/deployments/"+depID, otherKey, nil, nil)
	if crossDepResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant deployment GET, got %d", crossDepResp.StatusCode)
	}
	crossLogResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/deployments/"+depID+"/logs", otherKey, nil, nil)
	if crossLogResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant deployment logs GET, got %d", crossLogResp.StatusCode)
	}

	// 6. Worker claims and processes the queued job to completion.
	processed, err := w.ProcessOne(ctx, "test-worker")
	if err != nil {
		t.Fatalf("worker ProcessOne failed: %v", err)
	}
	if !processed {
		t.Fatalf("expected worker to claim and process 1 queued job")
	}

	// 7. Deployment reaches 'ready' and parent application reaches 'deployed'.
	statusResp, statusData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/deployments/"+depID, ownerKey, nil, nil)
	if statusResp.StatusCode != http.StatusOK || statusData["status"] != "ready" {
		t.Fatalf("expected deployment status 'ready', got status=%d data=%v", statusResp.StatusCode, statusData)
	}
	if statusData["finished_at"] == nil {
		t.Fatalf("expected finished_at timestamp to be populated on completed deployment")
	}

	appAfterResp, appAfterData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID, ownerKey, nil, nil)
	if appAfterResp.StatusCode != http.StatusOK || appAfterData["status"] != "deployed" {
		t.Fatalf("expected parent application status 'deployed', got %v", appAfterData["status"])
	}

	// 8. Components now carry simulated provider bindings (endpoints & resource IDs).
	compsResp, compsData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/components", ownerKey, nil, nil)
	if compsResp.StatusCode != http.StatusOK || compsData["count"].(float64) != 3 {
		t.Fatalf("expected 3 provisioned components, got status=%d data=%v", compsResp.StatusCode, compsData)
	}
	for _, rawComp := range compsData["components"].([]any) {
		comp := rawComp.(map[string]any)
		if comp["status"] != "provisioned" {
			t.Fatalf("expected component %s status 'provisioned', got %v", comp["name"], comp["status"])
		}
		binding := comp["provider_binding"].(map[string]any)
		if binding["endpoint"] == "" || binding["resource_id"] == "" {
			t.Fatalf("expected non-empty endpoint and resource_id in provider_binding, got %v", binding)
		}
	}

	// 9. Execution logs record the full lifecycle progression.
	logsResp, logsData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/deployments/"+depID+"/logs", ownerKey, nil, nil)
	if logsResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK fetching deployment logs, got %d", logsResp.StatusCode)
	}
	logs := logsData["logs"].([]any)
	if len(logs) < 7 {
		t.Fatalf("expected at least 7 stage log entries, got %d: %v", len(logs), logs)
	}

	// 10. Subsequent worker poll confirms queue is drained.
	again, err := w.ProcessOne(ctx, "test-worker")
	if err != nil || again {
		t.Fatalf("expected empty queue after job completion, got processed=%v err=%v", again, err)
	}
}

func TestAsyncDeploymentFailureDiagnostics(t *testing.T) {
	ts, _, w := setupTestServer(t)
	ctx := context.Background()

	key, _, _ := onboardTenant(t, ts, "failtest@zel.dev", "Tester", "fail-ws")

	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", key, nil, map[string]string{
		"name": "FailingApp",
	})
	appID := app["id"].(string)

	_, ver := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/versions", key, nil, map[string]string{
		"semantic_version": "0.1.0",
	})
	verID := ver["id"].(string)

	// Register a component configured to simulate a provider provisioning failure.
	doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/versions/"+verID+"/components", key, nil, map[string]any{
		"name":           "broken-db",
		"component_type": "database",
		"config": map[string]any{
			"engine":        "postgresql",
			"simulate_fail": true,
		},
	})

	// Advance application to 'configured' and trigger deployment.
	doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/lifecycle", key, nil, map[string]string{
		"status": "configured",
	})

	depResp, depData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/deployments", key, nil, nil)
	if depResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d", depResp.StatusCode)
	}
	depID := depData["id"].(string)

	if _, err := w.ProcessOne(ctx, "test-worker"); err != nil {
		t.Fatalf("unexpected worker error: %v", err)
	}

	// Verify both deployment and parent application reflect 'failed' state with diagnostic message.
	failedDepResp, failedDep := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/deployments/"+depID, key, nil, nil)
	if failedDepResp.StatusCode != http.StatusOK || failedDep["status"] != "failed" {
		t.Fatalf("expected deployment status 'failed', got %v", failedDep)
	}
	if !strings.Contains(failedDep["error_message"].(string), "broken-db") {
		t.Fatalf("expected error_message to identify failing component 'broken-db', got %v", failedDep["error_message"])
	}

	_, failedApp := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID, key, nil, nil)
	if failedApp["status"] != "failed" {
		t.Fatalf("expected application status 'failed', got %v", failedApp["status"])
	}

	_, logsData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/deployments/"+depID+"/logs", key, nil, nil)
	logs := logsData["logs"].([]any)
	lastLog := logs[len(logs)-1].(map[string]any)
	if lastLog["level"] != "error" || lastLog["stage"] != "failed" {
		t.Fatalf("expected final log entry to have level='error' stage='failed', got %v", lastLog)
	}
}
