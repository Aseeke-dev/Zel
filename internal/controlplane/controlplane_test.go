package controlplane_test

import (
	"net/http"
	"testing"
)

func TestTenantOnboardingWhoAmIAndAppLifecycle(t *testing.T) {
	ts, _ := setupTestServer(t)

	ownerKey, wsID, ownerID := onboardTenant(t, ts, "ibrahim@zel.dev", "Ibrahim", "ibrahim-interoperability")
	otherKey, _, _ := onboardTenant(t, ts, "other@zel.dev", "Other Dev", "other-tenant")

	// 1. Verify /v1/whoami returns authenticated developer & workspace
	whoResp, whoData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/whoami", ownerKey, nil, nil)
	if whoResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /v1/whoami, got %d: %v", whoResp.StatusCode, whoData)
	}
	if whoData["developer"].(map[string]any)["id"] != ownerID || whoData["workspace"].(map[string]any)["id"] != wsID {
		t.Fatalf("unexpected /v1/whoami payload: %v", whoData)
	}

	// 2. Create application -> defaults to status "draft"
	createResp, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", ownerKey, nil, map[string]string{
		"name":        "Hotel Booking API",
		"description": "Existing REST booking service",
		"environment": "production",
	})
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created creating app, got %d: %v", createResp.StatusCode, app)
	}
	appID := app["id"].(string)
	if app["status"] != "draft" {
		t.Fatalf("expected new application status 'draft', got %v", app["status"])
	}

	// 3. Cross-tenant isolation: other tenant cannot view or modify this app
	isoResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID, otherKey, nil, nil)
	if isoResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found for cross-tenant access, got %d", isoResp.StatusCode)
	}

	// 4. Lifecycle transitions: draft -> configured -> published -> disabled
	for _, nextStatus := range []string{"configured", "published", "disabled"} {
		trResp, trData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/lifecycle", ownerKey, nil, map[string]string{
			"status": nextStatus,
		})
		if trResp.StatusCode != http.StatusOK || trData["status"] != nextStatus {
			t.Fatalf("expected transition to %s, got status=%d data=%v", nextStatus, trResp.StatusCode, trData)
		}
	}

	// 5. Create immutable version snapshot
	verResp, verData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/versions", ownerKey, nil, map[string]string{
		"semantic_version": "1.0.0",
	})
	if verResp.StatusCode != http.StatusCreated || verData["version_number"].(float64) != 1 {
		t.Fatalf("expected 201 Created for version 1, got status=%d data=%v", verResp.StatusCode, verData)
	}
}
