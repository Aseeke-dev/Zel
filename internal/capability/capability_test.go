package capability_test

import (
	"errors"
	"testing"
	"time"

	"zel/internal/capability"
)

func TestNormalizeFromREST(t *testing.T) {
	now := time.Now().UTC()

	getCap, err := capability.NormalizeFromREST(capability.RESTNormalizationInput{
		ID:            "cap_search_hotels",
		WorkspaceID:   "ws_1",
		ApplicationID: "app_1",
		Name:          "search_hotels",
		Description:   "Search available hotels for a location and date range",
		Method:        "get",
		Path:          "/hotels/search",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"location": map[string]any{"type": "string"},
				"check_in": map[string]any{"type": "string", "format": "date"},
			},
			"required": []string{"location", "check_in"},
		},
	}, now)
	if err != nil {
		t.Fatalf("NormalizeFromREST GET failed: %v", err)
	}
	if getCap.Enabled || getCap.Status != capability.StatusDraft {
		t.Fatalf("expected imported REST capability to default to disabled draft, got enabled=%v status=%s", getCap.Enabled, getCap.Status)
	}
	if getCap.RiskLevel != capability.RiskLow || getCap.ConfirmationRequired {
		t.Fatalf("expected GET search_hotels to be low risk without confirmation, got risk=%s confirm=%v", getCap.RiskLevel, getCap.ConfirmationRequired)
	}
	if !getCap.ExecutionMapping.Timeout.Retryable {
		t.Fatalf("expected GET operation to be marked retryable")
	}
	if getCap.TimeoutMs != capability.DefaultTimeoutMs {
		t.Fatalf("expected default timeout %dms, got %dms", capability.DefaultTimeoutMs, getCap.TimeoutMs)
	}

	delCap, err := capability.NormalizeFromREST(capability.RESTNormalizationInput{
		ID:            "cap_delete_booking",
		WorkspaceID:   "ws_1",
		ApplicationID: "app_1",
		Name:          "delete_booking",
		Description:   "Cancel and delete a booking",
		Method:        "DELETE",
		Path:          "/bookings/{id}",
	}, now)
	if err != nil {
		t.Fatalf("NormalizeFromREST DELETE failed: %v", err)
	}
	if delCap.RiskLevel != capability.RiskHigh || !delCap.ConfirmationRequired {
		t.Fatalf("expected DELETE operation to be high risk with confirmation required, got risk=%s confirm=%v", delCap.RiskLevel, delCap.ConfirmationRequired)
	}
	if delCap.ExecutionMapping.Timeout.Retryable {
		t.Fatalf("expected DELETE operation not to be retryable")
	}
}

func TestNormalizeFromMCPAndAgentProjection(t *testing.T) {
	now := time.Now().UTC()

	mcpCap, err := capability.NormalizeFromMCP(capability.MCPNormalizationInput{
		ID:            "cap_refund_tx",
		WorkspaceID:   "ws_1",
		ApplicationID: "app_2",
		Transport:     "streamable_http",
		ToolName:      "issue_refund",
		Description:   "Issue a customer refund",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"transaction_id": map[string]any{"type": "string"},
				"amount":         map[string]any{"type": "number", "minimum": 1},
			},
			"required": []string{"transaction_id", "amount"},
		},
	}, now)
	if err != nil {
		t.Fatalf("NormalizeFromMCP failed: %v", err)
	}
	if mcpCap.Enabled || mcpCap.Status != capability.StatusDraft {
		t.Fatalf("expected MCP tool to default to disabled draft")
	}
	if mcpCap.RiskLevel != capability.RiskHigh || !mcpCap.ConfirmationRequired {
		t.Fatalf("expected issue_refund to be classified high risk with confirmation")
	}
	if mcpCap.TimeoutMs != capability.DefaultTimeoutMs {
		t.Fatalf("expected default timeout %dms, got %dms", capability.DefaultTimeoutMs, mcpCap.TimeoutMs)
	}

	tool := mcpCap.ToAgentTool()
	if tool.Name != "issue_refund" || !tool.ConfirmationRequired || tool.RiskLevel != capability.RiskHigh {
		t.Fatalf("unexpected agent tool projection: %+v", tool)
	}
}

func TestValidateInputAgainstSchema(t *testing.T) {
	schema := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"location", "check_in", "guests"},
		"properties": map[string]any{
			"location": map[string]any{"type": "string", "minLength": 2},
			"check_in": map[string]any{"type": "string", "format": "date"},
			"guests":   map[string]any{"type": "integer", "minimum": 1, "maximum": 10},
			"tier":     map[string]any{"type": "string", "enum": []string{"standard", "suite"}},
		},
	}

	if err := capability.ValidateSchemaDefinition(schema); err != nil {
		t.Fatalf("expected schema definition to be valid: %v", err)
	}

	validInput := map[string]any{
		"location": "Abuja",
		"check_in": "2026-12-15",
		"guests":   2,
		"tier":     "suite",
	}
	if err := capability.ValidateInputAgainstSchema(schema, validInput); err != nil {
		t.Fatalf("expected valid input to pass: %v", err)
	}

	invalidInput := map[string]any{
		"location": "A",
		"check_in": "15-12-2026",
		"guests":   2.5,
		"tier":     "penthouse",
		"extra":    true,
	}
	err := capability.ValidateInputAgainstSchema(schema, invalidInput)
	if !errors.Is(err, capability.ErrInputValidation) {
		t.Fatalf("expected ErrInputValidation, got %v", err)
	}
	var valErr *capability.SchemaValidationError
	if !errors.As(err, &valErr) || len(valErr.Issues) != 5 {
		t.Fatalf("expected 5 validation issues, got %+v", valErr)
	}
}
