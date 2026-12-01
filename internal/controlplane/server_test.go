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
	"testing"

	"zel/internal/controlplane"
	"zel/internal/database"
	"zel/internal/middleware"
	"zel/internal/netguard"
	"zel/internal/vault"

	"github.com/jackc/pgx/v5/pgxpool"
)

const defaultTestDatabaseURL = "postgres://zel:zel_dev_password@localhost:5434/zel_test?sslmode=disable"
const testEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func setupTestServer(t *testing.T) (*httptest.Server, *pgxpool.Pool) {
	return setupTestServerWithOptions(t, false, netguard.Options{})
}

func setupTestServerWithVault(t *testing.T, netOpts netguard.Options) (*httptest.Server, *pgxpool.Pool) {
	return setupTestServerWithOptions(t, true, netOpts)
}

func setupTestServerWithOptions(t *testing.T, withVault bool, netOpts netguard.Options) (*httptest.Server, *pgxpool.Pool) {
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
	if withVault {
		cipher, err := vault.NewCipherFromEnv(testEncryptionKey)
		if err != nil {
			t.Fatalf("create test vault cipher: %v", err)
		}
		svc.ConfigureInteroperability(vault.NewService(pool, cipher), netOpts)
	}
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

func TestApplicationVersionsAreImmutableSnapshots(t *testing.T) {
	ts, _ := setupTestServer(t)
	key, _, _ := onboardTenant(t, ts, "versions@zel.dev", "Version Tester", "versions-ws")

	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", key, nil, map[string]string{
		"name": "VersionedApp",
	})
	appID := app["id"].(string)

	createResp, version := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/versions", key, nil, map[string]string{
		"semantic_version": "1.0.0",
		"manifest_yaml":    "apiVersion: zel.dev/v1\n",
	})
	if createResp.StatusCode != http.StatusCreated || version["version_number"] != float64(1) {
		t.Fatalf("expected first version to be created, got status=%d data=%v", createResp.StatusCode, version)
	}

	versionID := version["id"].(string)
	getResp, storedVersion := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/versions/"+versionID, key, nil, nil)
	if getResp.StatusCode != http.StatusOK || storedVersion["semantic_version"] != "1.0.0" {
		t.Fatalf("expected stored version 1.0.0, got status=%d data=%v", getResp.StatusCode, storedVersion)
	}

	listResp, listData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/versions", key, nil, nil)
	if listResp.StatusCode != http.StatusOK || listData["count"] != float64(1) {
		t.Fatalf("expected one immutable version, got status=%d data=%v", listResp.StatusCode, listData)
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

	viewerLifecycleResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/lifecycle", bobKey, map[string]string{
		"X-Workspace-ID": alphaWsID,
	}, map[string]string{"status": "configured"})
	if viewerLifecycleResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for viewer changing lifecycle, got %d", viewerLifecycleResp.StatusCode)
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

	applicationLimit := controlplane.DefaultTenantQuotas().MaxApplications
	for i := 1; i <= applicationLimit; i++ {
		resp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", noisyKey, nil, map[string]string{
			"name": fmt.Sprintf("App-%d", i),
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("expected 201 for app %d, got %d", i, resp.StatusCode)
		}
	}

	overQuotaResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", noisyKey, nil, map[string]string{
		"name": fmt.Sprintf("App-%d-Blocked", applicationLimit+1),
	})
	if overQuotaResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on app %d, got %d", applicationLimit+1, overQuotaResp.StatusCode)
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
