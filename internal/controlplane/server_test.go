//go:build ignore

package controlplane_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"zel/internal/controlplane"
	"zel/internal/middleware"
)

// setupTestServer wires the full HTTP router, middleware stack, service, and in-memory store
// identically to cmd/server/main.go so tests exercise real routing and middleware behavior.
func setupTestServer(t *testing.T) *httptest.Server {
	t.Helper()

	store := controlplane.NewMemoryStore()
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
	return ts
}

// doJSON sends an HTTP request with optional Bearer token, custom headers, and JSON body.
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

func onboardTenant(t *testing.T, ts *httptest.Server, email, name, slug string) (apiKey string, workspaceID string, devID string) {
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

func TestHealthAndOnboarding(t *testing.T) {
	ts := setupTestServer(t)

	// 1. Health check requires no authentication and attaches X-Request-ID.
	resp, body := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/healthz", "", nil, nil)
	if resp.StatusCode != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("unexpected health response: status=%d body=%v", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Request-ID") == "" {
		t.Fatal("expected X-Request-ID header on response")
	}

	// 2. Register developer and verify /v1/me profile retrieval.
	key, wsID, devID := onboardTenant(t, ts, "ada@zel.dev", "Ada Lovelace", "ada-labs")

	meResp, meData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/me", key, nil, nil)
	if meResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on /v1/me, got %d", meResp.StatusCode)
	}
	devObj := meData["developer"].(map[string]any)
	wsObj := meData["workspace"].(map[string]any)
	if devObj["id"] != devID || wsObj["id"] != wsID {
		t.Fatalf("profile mismatch: got dev=%v ws=%v", devObj["id"], wsObj["id"])
	}

	// 3. Duplicate email must fail with 409 Conflict.
	dupResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/developers", "", nil, map[string]string{
		"email":          "ada@zel.dev",
		"name":           "Duplicate Ada",
		"workspace_slug": "ada-labs-2",
	})
	if dupResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for duplicate email, got %d", dupResp.StatusCode)
	}
}

func TestCrossTenantIsolation(t *testing.T) {
	ts := setupTestServer(t)

	keyA, _, _ := onboardTenant(t, ts, "alice@alpha.dev", "Alice", "alpha-org")
	keyB, _, _ := onboardTenant(t, ts, "bob@beta.dev", "Bob", "beta-org")

	// Tenant A creates a private application.
	createResp, appA := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", keyA, nil, map[string]string{
		"name":        "NexaMarket",
		"description": "AI ecommerce backend",
		"environment": "production",
	})
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %v", createResp.StatusCode, appA)
	}
	appAID := appA["id"].(string)

	// Tenant B lists applications -> must see 0 apps.
	listResp, listData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications", keyB, nil, nil)
	if listResp.StatusCode != http.StatusOK || listData["count"].(float64) != 0 {
		t.Fatalf("expected Tenant B to see 0 apps, got %v", listData)
	}

	// Tenant B tries to GET, PATCH, and DELETE Tenant A's app -> all must return 404 Not Found.
	getResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appAID, keyB, nil, nil)
	if getResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant GET, got %d", getResp.StatusCode)
	}

	patchResp, _ := doJSON(t, ts.Client(), http.MethodPatch, ts.URL+"/v1/applications/"+appAID, keyB, nil, map[string]string{
		"name": "HackedName",
	})
	if patchResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant PATCH, got %d", patchResp.StatusCode)
	}

	delResp, _ := doJSON(t, ts.Client(), http.MethodDelete, ts.URL+"/v1/applications/"+appAID, keyB, nil, nil)
	if delResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on cross-tenant DELETE, got %d", delResp.StatusCode)
	}
}

func TestMultiStrategyTenantIdentification(t *testing.T) {
	ts := setupTestServer(t)

	key, wsID, _ := onboardTenant(t, ts, "sam@acme.dev", "Sam", "acme")

	// Create one app using default token resolution.
	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", key, nil, map[string]string{
		"name": "AcmeBilling",
	})
	appID := app["id"].(string)

	// 1. Access via X-Workspace-ID header.
	respHeader, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID, key, map[string]string{
		"X-Workspace-ID": wsID,
	}, nil)
	if respHeader.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 via X-Workspace-ID header, got %d", respHeader.StatusCode)
	}

	// 2. Access via URL path (/v1/workspaces/{workspace_id}/applications/{id}).
	respPath, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/workspaces/"+wsID+"/applications/"+appID, key, nil, nil)
	if respPath.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 via URL path parameter, got %d", respPath.StatusCode)
	}

	// 3. Access via subdomain Host header (acme.api.zel.dev).
	respSubdomain, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID, key, map[string]string{
		"Host": "acme.api.zel.dev",
	}, nil)
	if respSubdomain.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 via subdomain slug, got %d", respSubdomain.StatusCode)
	}
}

func TestNoisyNeighborQuotasAndRateLimiting(t *testing.T) {
	ts := setupTestServer(t)

	noisyKey, _, _ := onboardTenant(t, ts, "noisy@spam.dev", "Noisy Tenant", "noisy-tenant")
	quietKey, _, _ := onboardTenant(t, ts, "quiet@clean.dev", "Quiet Tenant", "quiet-tenant")

	// 1. Quota test: DefaultTenantQuotas allows 5 applications; the 6th must return 429.
	for i := 1; i <= 5; i++ {
		resp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", noisyKey, nil, map[string]string{
			"name": fmt.Sprintf("App-%d", i),
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("expected 201 for app %d, got %d", i, resp.StatusCode)
		}
	}

	quotaResp, quotaErr := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", noisyKey, nil, map[string]string{
		"name": "App-6-Over-Quota",
	})
	if quotaResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests on 6th app, got %d: %v", quotaResp.StatusCode, quotaErr)
	}

	// 2. Rate limit test: Exhaust noisy tenant's burst capacity (20 tokens),
	// then confirm quiet tenant is completely unaffected.
	throttled := false
	for i := 0; i < 30; i++ {
		resp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications", noisyKey, nil, nil)
		if resp.StatusCode == http.StatusTooManyRequests {
			throttled = true
			break
		}
	}
	if !throttled {
		t.Fatal("expected noisy tenant to be throttled with 429 after exceeding burst capacity")
	}

	// Quiet tenant's bucket must still be full and return 200 OK immediately.
	quietResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications", quietKey, nil, nil)
	if quietResp.StatusCode != http.StatusOK {
		t.Fatalf("expected quiet tenant to succeed with 200 OK while noisy tenant is throttled, got %d", quietResp.StatusCode)
	}
}

func TestApplicationAndDeveloperEndpoints(t *testing.T) {
	ts := setupTestServer(t)

	key, wsID, devID := onboardTenant(t, ts, "lifecycle@zel.dev", "Lifecycle Developer", "lifecycle")

	// Developer retrieval endpoint.
	devResp, devData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/developers/"+devID, key, nil, nil)
	if devResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for developer retrieval, got %d: %v", devResp.StatusCode, devData)
	}
	if devData["workspace"].(map[string]any)["id"] != wsID {
		t.Fatalf("developer retrieval returned the wrong workspace: %v", devData)
	}

	// Application creation endpoint.
	createResp, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", key, nil, map[string]string{
		"name":        "LifecycleApp",
		"description": "Initial description",
		"environment": "development",
	})
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for application creation, got %d: %v", createResp.StatusCode, app)
	}
	appID := app["id"].(string)

	// Application retrieval endpoint.
	getResp, getData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID, key, nil, nil)
	if getResp.StatusCode != http.StatusOK || getData["id"] != appID {
		t.Fatalf("expected successful application retrieval, got %d: %v", getResp.StatusCode, getData)
	}

	// Application list endpoint.
	listResp, listData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications", key, nil, nil)
	if listResp.StatusCode != http.StatusOK || listData["count"].(float64) != 1 {
		t.Fatalf("expected one application in the list, got %d: %v", listResp.StatusCode, listData)
	}

	// Application update endpoint.
	patchResp, patched := doJSON(t, ts.Client(), http.MethodPatch, ts.URL+"/v1/applications/"+appID, key, nil, map[string]any{
		"name":        "LifecycleAppUpdated",
		"description": "Updated description",
		"environment": "staging",
		"status":      "active",
	})
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for application update, got %d: %v", patchResp.StatusCode, patched)
	}
	if patched["name"] != "LifecycleAppUpdated" || patched["environment"] != "staging" || patched["status"] != "active" {
		t.Fatalf("application update fields were not persisted: %v", patched)
	}

	// Invalid update input.
	invalidResp, invalidData := doJSON(t, ts.Client(), http.MethodPatch, ts.URL+"/v1/applications/"+appID, key, nil, map[string]string{
		"environment": "not-an-environment",
	})
	if invalidResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid environment, got %d: %v", invalidResp.StatusCode, invalidData)
	}

	// Application deletion endpoint.
	deleteResp, _ := doJSON(t, ts.Client(), http.MethodDelete, ts.URL+"/v1/applications/"+appID, key, nil, nil)
	if deleteResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 for application deletion, got %d", deleteResp.StatusCode)
	}

	deletedResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID, key, nil, nil)
	if deletedResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected deleted application to return 404, got %d", deletedResp.StatusCode)
	}
}

func TestMiddlewareAuthenticationAndRequestID(t *testing.T) {
	ts := setupTestServer(t)

	// Public route remains available without credentials.
	healthResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/healthz", "", nil, nil)
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("health endpoint should be public, got %d", healthResp.StatusCode)
	}

	// Missing bearer credentials must be rejected before tenant resolution.
	missingResp, missingData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/me", "", nil, nil)
	if missingResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing credentials, got %d: %v", missingResp.StatusCode, missingData)
	}

	// Malformed bearer credentials must be rejected.
	malformedResp, malformedData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/me", "", map[string]string{
		"Authorization": "Token not-a-bearer-key",
	}, nil)
	if malformedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for malformed Authorization header, got %d: %v", malformedResp.StatusCode, malformedData)
	}

	// Invalid bearer tokens must be rejected.
	invalidResp, invalidData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/me", "not-a-valid-key", nil, nil)
	if invalidResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid token, got %d: %v", invalidResp.StatusCode, invalidData)
	}

	key, wsID, _ := onboardTenant(t, ts, "middleware@zel.dev", "Middleware Developer", "middleware")

	// A caller-provided request ID must be preserved and returned.
	customReqID := "req-test-middleware"
	okResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/me", key, map[string]string{
		"X-Request-ID": customReqID,
	}, nil)
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with a valid token, got %d", okResp.StatusCode)
	}
	if okResp.Header.Get("X-Request-ID") != customReqID {
		t.Fatalf("expected request ID %q, got %q", customReqID, okResp.Header.Get("X-Request-ID"))
	}

	// Unknown workspace IDs must fail tenant resolution.
	unknownWorkspaceResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/me", key, map[string]string{
		"X-Workspace-ID": "ws_unknown",
	}, nil)
	if unknownWorkspaceResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown workspace ID, got %d", unknownWorkspaceResp.StatusCode)
	}

	// Correct workspace header must select the authenticated tenant.
	headerResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/me", key, map[string]string{
		"X-Workspace-ID": wsID,
	}, nil)
	if headerResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for matching workspace header, got %d", headerResp.StatusCode)
	}
}

func TestTenantOffboardingCascade(t *testing.T) {
	ts := setupTestServer(t)

	key, _, _ := onboardTenant(t, ts, "leave@bye.dev", "Leaving Dev", "leaving-ws")

	// Create an application before offboarding.
	doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", key, nil, map[string]string{
		"name": "TempApp",
	})

	// Trigger workspace offboarding.
	delResp, _ := doJSON(t, ts.Client(), http.MethodDelete, ts.URL+"/v1/workspaces/current", key, nil, nil)
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 No Content on offboarding, got %d", delResp.StatusCode)
	}

	// Subsequent requests with the old API key must be rejected with 401 Unauthorized.
	afterResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications", key, nil, nil)
	if afterResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized after workspace deletion, got %d", afterResp.StatusCode)
	}
}
