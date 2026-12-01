package openapi_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"zel/internal/capability"
	"zel/internal/importer/openapi"
	"zel/internal/netguard"
)

const sampleHotelOpenAPIYAML = `
openapi: 3.0.3
info:
  title: Hotel Booking API
  version: 1.2.0
  description: Existing REST booking service
servers:
  - url: https://{region}.api.example.com/v1
    variables:
      region:
        default: eu-west
security:
  - ApiKeyAuth: []
components:
  securitySchemes:
    ApiKeyAuth:
      type: apiKey
      in: header
      name: X-API-Key
  schemas:
    HotelSearchResponse:
      type: object
      properties:
        hotels:
          type: array
          items:
            type: string
    CreateBookingRequest:
      type: object
      required:
        - hotel_id
        - guest_email
      properties:
        hotel_id:
          type: string
        guest_email:
          type: string
          format: email
        nights:
          type: integer
          minimum: 1
paths:
  /hotels/search:
    get:
      operationId: search_hotels
      summary: Search available hotels
      parameters:
        - name: location
          in: query
          required: true
          schema:
            type: string
        - name: check_in
          in: query
          required: true
          schema:
            type: string
            format: date
      responses:
        "200":
          description: Matching hotels
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/HotelSearchResponse"
  /bookings:
    post:
      operationId: create_booking
      summary: Create a hotel reservation
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/CreateBookingRequest"
      responses:
        "201":
          description: Booking created
  /bookings/{booking_id}:
    parameters:
      - name: booking_id
        in: path
        required: true
        schema:
          type: string
    delete:
      operationId: delete_booking
      summary: Cancel and delete a reservation
      responses:
        "204":
          description: Deleted
`

func TestParseDocumentYAMLAndNormalization(t *testing.T) {
	res, err := openapi.ParseDocument([]byte(sampleHotelOpenAPIYAML), openapi.ParseOptions{
		WorkspaceID:   "ws_1",
		ApplicationID: "app_1",
	})
	if err != nil {
		t.Fatalf("ParseDocument failed: %v", err)
	}

	if res.Title != "Hotel Booking API" {
		t.Fatalf("unexpected title: %s", res.Title)
	}
	if res.BaseURL != "https://eu-west.api.example.com/v1" {
		t.Fatalf("expected server variable substitution, got %s", res.BaseURL)
	}
	if len(res.SecuritySchemes) != 1 || res.SecuritySchemes[0].Name != "ApiKeyAuth" {
		t.Fatalf("unexpected security schemes: %+v", res.SecuritySchemes)
	}
	if len(res.Capabilities) != 3 {
		t.Fatalf("expected 3 capabilities, got %d", len(res.Capabilities))
	}

	byName := make(map[string]capability.CanonicalCapability)
	for _, c := range res.Capabilities {
		if c.Enabled || c.Status != capability.StatusDraft {
			t.Fatalf("capability %s must default to disabled draft, got enabled=%v status=%s", c.Name, c.Enabled, c.Status)
		}
		byName[c.Name] = c
	}

	// Verify GET /hotels/search
	search := byName["search_hotels"]
	if search.RiskLevel != capability.RiskLow || search.ConfirmationRequired {
		t.Fatalf("expected search_hotels to be low risk, got %s", search.RiskLevel)
	}
	if len(search.OutputSchema) == 0 {
		t.Fatalf("expected $ref response schema to be resolved on search_hotels")
	}

	// Verify POST /bookings merged requestBody properties into input_schema
	create := byName["create_booking"]
	if create.RiskLevel != capability.RiskMedium {
		t.Fatalf("expected create_booking to be medium risk, got %s", create.RiskLevel)
	}
	props, _ := create.InputSchema["properties"].(map[string]any)
	if _, hasHotelID := props["hotel_id"]; !hasHotelID {
		t.Fatalf("expected hotel_id from requestBody $ref in input_schema: %+v", create.InputSchema)
	}

	// Verify DELETE /bookings/{booking_id} inherited path parameter and high risk
	del := byName["delete_booking"]
	if del.RiskLevel != capability.RiskHigh || !del.ConfirmationRequired {
		t.Fatalf("expected delete_booking to be high risk with confirmation, got risk=%s confirm=%v", del.RiskLevel, del.ConfirmationRequired)
	}
	delProps, _ := del.InputSchema["properties"].(map[string]any)
	if _, hasBookingID := delProps["booking_id"]; !hasBookingID {
		t.Fatalf("expected path-level booking_id parameter merged into delete_booking")
	}
}

func TestRecursiveRefCycleAndExternalRefBlocked(t *testing.T) {
	recursiveSpec := `
openapi: 3.1.0
info:
  title: Tree API
  version: 1.0.0
components:
  schemas:
    TreeNode:
      type: object
      properties:
        name:
          type: string
        parent:
          $ref: "#/components/schemas/TreeNode"
paths:
  /nodes:
    post:
      operationId: create_node
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/TreeNode"
      responses:
        "200":
          description: ok
`
	res, err := openapi.ParseDocument([]byte(recursiveSpec), openapi.ParseOptions{
		WorkspaceID:   "ws_1",
		ApplicationID: "app_1",
	})
	if err != nil || len(res.Capabilities) != 1 {
		t.Fatalf("expected recursive $ref to resolve without infinite loop, got err=%v", err)
	}

	ssrfRefSpec := `
openapi: 3.0.0
info:
  title: Evil Ref API
  version: 1.0.0
paths:
  /leak:
    get:
      responses:
        "200":
          $ref: "http://169.254.169.254/latest/meta-data/"
`
	if _, err := openapi.ParseDocument([]byte(ssrfRefSpec), openapi.ParseOptions{
		WorkspaceID:   "ws_1",
		ApplicationID: "app_1",
	}); !errors.Is(err, openapi.ErrInvalidSpec) {
		t.Fatalf("expected external $ref to be rejected with ErrInvalidSpec, got %v", err)
	}
}

func TestFetchAndParseURL(t *testing.T) {
	ctx := context.Background()

	// Strict options block localhost spec_url
	_, err := openapi.FetchAndParseURL(ctx, "http://127.0.0.1:8080/openapi.yaml", netguard.Options{}, openapi.ParseOptions{
		WorkspaceID:   "ws_1",
		ApplicationID: "app_1",
	})
	if !errors.Is(err, netguard.ErrUnsafeURL) {
		t.Fatalf("expected ErrUnsafeURL for localhost spec_url under strict options, got %v", err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write([]byte(sampleHotelOpenAPIYAML))
	}))
	defer ts.Close()

	devOpts := netguard.Options{AllowHTTP: true, AllowPrivateNetworks: true}
	res, err := openapi.FetchAndParseURL(ctx, ts.URL+"/openapi.yaml", devOpts, openapi.ParseOptions{
		WorkspaceID:   "ws_1",
		ApplicationID: "app_1",
	})
	if err != nil || len(res.Capabilities) != 3 {
		t.Fatalf("FetchAndParseURL failed: err=%v caps=%d", err, len(res.Capabilities))
	}
}
