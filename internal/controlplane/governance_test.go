package controlplane_test

import (
	"net/http"
	"strings"
	"testing"

	"zel/internal/netguard"
)

func TestCapabilityGovernanceAndImmutablePublish(t *testing.T) {
	ts, _ := setupTestServerWithVault(t, netguard.Options{
		AllowHTTP:            true,
		AllowPrivateNetworks: true,
	})

	apiKey, _, _ := onboardTenant(t, ts, "gov-owner@zel.dev", "Governance Owner", "gov-ws")

	// 1. Create application
	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", apiKey, nil, map[string]string{
		"name":        "Inventory API",
		"environment": "production",
	})
	appID := app["id"].(string)

	// 2. Publish must fail before connection and enabled capabilities exist
	pubEarlyResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/publish", apiKey, nil, nil)
	if pubEarlyResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request publishing unconfigured app, got %d", pubEarlyResp.StatusCode)
	}

	// 3. Configure upstream REST connection
	_, _ = doJSON(t, ts.Client(), http.MethodPut, ts.URL+"/v1/applications/"+appID+"/connection", apiKey, nil, map[string]any{
		"protocol":  "rest",
		"base_url":  "https://inventory.example.com/v1",
		"auth_type": "none",
	})

	// 4. Import OpenAPI YAML specification (all capabilities start disabled)
	specYAML := `
openapi: 3.0.3
info:
  title: Inventory Service
  version: 1.0.0
paths:
  /items:
    get:
      operationId: list_items
      summary: List warehouse items
      responses:
        "200":
          description: ok
    delete:
      operationId: wipe_items
      summary: Delete all items
      responses:
        "204":
          description: deleted
`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/applications/"+appID+"/import/openapi", strings.NewReader(specYAML))
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/yaml")
	impResp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("import openapi: %v", err)
	}
	_ = impResp.Body.Close()

	// Publish still fails because zero capabilities are enabled
	pubZeroResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/publish", apiKey, nil, nil)
	if pubZeroResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request when zero capabilities are enabled, got %d", pubZeroResp.StatusCode)
	}

	// 5. Inspect and approve only `list_items` (leaving `wipe_items` disabled)
	_, capsData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/capabilities", apiKey, nil, nil)
	var listItemsID string
	for _, raw := range capsData["capabilities"].([]any) {
		c := raw.(map[string]any)
		if c["name"] == "list_items" {
			listItemsID = c["id"].(string)
			if timeout := c["timeout_ms"]; timeout != float64(15000) {
				t.Fatalf("newly imported capability timeout_ms = %v, want 15000", timeout)
			}
		}
	}
	if listItemsID == "" {
		t.Fatal("expected imported list_items capability")
	}

	getCapResp, capDetail := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/capabilities/"+listItemsID, apiKey, nil, nil)
	if getCapResp.StatusCode != http.StatusOK || capDetail["name"] != "list_items" {
		t.Fatalf("GET capability failed: status=%d data=%v", getCapResp.StatusCode, capDetail)
	}
	if timeout := capDetail["timeout_ms"]; timeout != float64(15000) {
		t.Fatalf("GET capability timeout_ms = %v, want 15000", timeout)
	}

	invalidTimeoutResp, _ := doJSON(t, ts.Client(), http.MethodPatch, ts.URL+"/v1/capabilities/"+listItemsID, apiKey, nil, map[string]any{
		"timeout_ms": 99,
	})
	if invalidTimeoutResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected invalid timeout_ms to be rejected, got %d", invalidTimeoutResp.StatusCode)
	}
	invalidRateLimitResp, _ := doJSON(t, ts.Client(), http.MethodPatch, ts.URL+"/v1/capabilities/"+listItemsID, apiKey, nil, map[string]any{
		"rate_limit_rpm": 0,
	})
	if invalidRateLimitResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected non-positive rate_limit_rpm to be rejected, got %d", invalidRateLimitResp.StatusCode)
	}

	patchResp, patchedCap := doJSON(t, ts.Client(), http.MethodPatch, ts.URL+"/v1/capabilities/"+listItemsID, apiKey, nil, map[string]any{
		"description":          "Approved read-only warehouse item lookup",
		"required_permissions": []string{"inventory:read"},
		"risk_level":           "low",
		"enabled":              true,
		"timeout_ms":           30000,
		"rate_limit_rpm":       120,
	})
	if patchResp.StatusCode != http.StatusOK || patchedCap["enabled"] != true || patchedCap["status"] != "approved" {
		t.Fatalf("PATCH capability failed: status=%d data=%v", patchResp.StatusCode, patchedCap)
	}
	if patchedCap["timeout_ms"] != float64(30000) || patchedCap["rate_limit_rpm"] != float64(120) {
		t.Fatalf("PATCH execution controls were not persisted: %v", patchedCap)
	}

	// 6. Publish v1 -> verify snapshot contains only `list_items`
	pubResp, pubData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/publish", apiKey, nil, nil)
	if pubResp.StatusCode != http.StatusOK {
		t.Fatalf("publish v1 failed: status=%d data=%v", pubResp.StatusCode, pubData)
	}
	appMap := pubData["application"].(map[string]any)
	verMap := pubData["version"].(map[string]any)
	if appMap["status"] != "published" || int(verMap["version_number"].(float64)) != 1 {
		t.Fatalf("unexpected publish response: %v", pubData)
	}

	// 7. Mutate capability description after publish and verify v1 snapshot remains immutable
	_, _ = doJSON(t, ts.Client(), http.MethodPatch, ts.URL+"/v1/capabilities/"+listItemsID, apiKey, nil, map[string]any{
		"description":      "Modified v2 draft description",
		"clear_rate_limit": true,
	})
	_, currentCap := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/capabilities/"+listItemsID, apiKey, nil, nil)
	if _, exists := currentCap["rate_limit_rpm"]; exists {
		t.Fatalf("expected clear_rate_limit to remove rate_limit_rpm, got %v", currentCap["rate_limit_rpm"])
	}
	_, versData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/versions", apiKey, nil, nil)
	v1Snap := versData["versions"].([]any)[0].(map[string]any)["snapshot"].(map[string]any)
	v1Cap := v1Snap["capabilities"].([]any)[0].(map[string]any)
	v1CapDesc := v1Cap["description"].(string)
	if v1CapDesc != "Approved read-only warehouse item lookup" {
		t.Fatalf("version 1 snapshot was mutated! got %q", v1CapDesc)
	}
	if v1Cap["timeout_ms"] != float64(30000) || v1Cap["rate_limit_rpm"] != float64(120) {
		t.Fatalf("version 1 snapshot did not capture execution controls: %v", v1Cap)
	}

	// 8. Unpublish transitions app back to 'configured' while preserving historical versions
	unpubResp, unpubApp := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/unpublish", apiKey, nil, nil)
	if unpubResp.StatusCode != http.StatusOK || unpubApp["status"] != "configured" {
		t.Fatalf("unpublish failed: status=%d data=%v", unpubResp.StatusCode, unpubApp)
	}
	_, versAfterUnpub := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/versions", apiKey, nil, nil)
	if int(versAfterUnpub["count"].(float64)) != 1 {
		t.Fatalf("expected historical version snapshot to persist after unpublish, got %v", versAfterUnpub)
	}
}
