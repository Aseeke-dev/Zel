package controlplane_test

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"zel/internal/netguard"
)

func TestCredentialsConnectionAndOpenAPIImport(t *testing.T) {
	ts, _ := setupTestServerWithVault(t, netguard.Options{
		AllowHTTP:            true,
		AllowPrivateNetworks: true,
	})

	apiKey, _, _ := onboardTenant(t, ts, "api-owner@zel.dev", "API Owner", "openapi-ws")

	// 1. Create application
	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", apiKey, nil, map[string]string{
		"name":        "Payments REST API",
		"environment": "production",
	})
	appID := app["id"].(string)

	// 2. Store API key credential -> verify secret never appears in response
	rawSecret := "sk_live_very_secret_payment_key_4499"
	credResp, credData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/credentials", apiKey, nil, map[string]any{
		"credential_type": "api_key",
		"secret": map[string]any{
			"api_key":     rawSecret,
			"header_name": "X-API-Key",
			"in":          "header",
		},
	})
	if credResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created storing credential, got %d: %v", credResp.StatusCode, credData)
	}
	credID := credData["id"].(string)
	if credData["key_hint"] != "sk_l...4499" {
		t.Fatalf("unexpected key_hint: %v", credData["key_hint"])
	}

	// 3. Configure upstream REST connection referencing the vault credential
	connResp, connData := doJSON(t, ts.Client(), http.MethodPut, ts.URL+"/v1/applications/"+appID+"/connection", apiKey, nil, map[string]any{
		"protocol":      "rest",
		"transport":     "http",
		"base_url":      "https://api.payments.example.com/v1",
		"auth_type":     "api_key",
		"credential_id": credID,
	})
	if connResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK configuring connection, got %d: %v", connResp.StatusCode, connData)
	}

	// Verify application automatically transitioned from 'draft' -> 'configured'
	_, updatedApp := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID, apiKey, nil, nil)
	if updatedApp["status"] != "configured" {
		t.Fatalf("expected app status 'configured', got %v", updatedApp["status"])
	}

	// 4. Import OpenAPI 3.0 YAML specification directly
	specYAML := `
openapi: 3.0.3
info:
  title: Payments API
  version: 1.0.0
servers:
  - url: https://api.payments.example.com/v1
paths:
  /charges:
    get:
      operationId: list_charges
      summary: List recent charges
      responses:
        "200":
          description: ok
    post:
      operationId: create_charge
      summary: Charge a customer card
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [amount_cents]
              properties:
                amount_cents:
                  type: integer
      responses:
        "201":
          description: created
`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/applications/"+appID+"/import/openapi", strings.NewReader(specYAML))
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/yaml")
	impResp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("import openapi request failed: %v", err)
	}
	defer impResp.Body.Close()
	impBody, _ := io.ReadAll(impResp.Body)
	if impResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK importing OpenAPI, got %d: %s", impResp.StatusCode, string(impBody))
	}
	if bytes.Contains(impBody, []byte(rawSecret)) {
		t.Fatalf("raw secret leaked in import response")
	}

	// 5. Verify imported capabilities are listed as disabled drafts
	capsResp, capsData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/capabilities", apiKey, nil, nil)
	if capsResp.StatusCode != http.StatusOK || capsData["count"].(float64) != 2 {
		t.Fatalf("expected 2 imported capabilities, got status=%d data=%v", capsResp.StatusCode, capsData)
	}
	for _, rawCap := range capsData["capabilities"].([]any) {
		capMap := rawCap.(map[string]any)
		if capMap["enabled"] != false || capMap["status"] != "draft" {
			t.Fatalf("expected imported capability to be disabled draft, got %v", capMap)
		}
	}
}

// Control Plane Connection, Credential & OpenAPI Import Endpoints
// CLI Commands (`zel secret`, `zel connection`, `zel import openapi`) & End-to-End Verification
