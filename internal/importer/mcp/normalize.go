package mcp

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"zel/internal/capability"
	"zel/internal/policy"
)

var (
	highRiskPrefixes = []string{
		"delete_", "remove_", "destroy_", "drop_", "purge_",
		"revoke_", "cancel_", "wipe_", "terminate_", "erase_",
	}
	lowRiskPrefixes = []string{
		"get_", "list_", "search_", "find_", "read_", "fetch_",
		"lookup_", "describe_", "inspect_", "count_", "check_",
		"query_", "view_", "show_",
	}
)

func classifyMCPToolRisk(tool DiscoveredTool) (capability.RiskLevel, bool) {
	if tool.Annotations != nil {
		if tool.Annotations.DestructiveHint != nil && *tool.Annotations.DestructiveHint {
			return capability.RiskHigh, true
		}
		if tool.Annotations.ReadOnlyHint != nil && *tool.Annotations.ReadOnlyHint {
			return capability.RiskLow, false
		}
	}

	lower := strings.ToLower(strings.TrimSpace(tool.Name))
	for _, prefix := range highRiskPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return capability.RiskHigh, true
		}
	}
	for _, prefix := range lowRiskPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return capability.RiskLow, false
		}
	}

	// State-mutating or ambiguous MCP tools default to medium risk.
	return capability.RiskMedium, false
}

func normalizeMCPTools(workspaceID, appID string, tools []DiscoveredTool, now time.Time) ([]capability.CanonicalCapability, []string, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	out := make([]capability.CanonicalCapability, 0, len(tools))
	warnings := make([]string, 0)
	usedNames := make(map[string]int)

	for _, tool := range tools {
		rawName := strings.TrimSpace(tool.Name)
		if rawName == "" {
			warnings = append(warnings, "skipped unnamed MCP tool returned by upstream server")
			continue
		}

		sanitized := capability.SanitizeCapabilityName(rawName)
		count := usedNames[sanitized]
		usedNames[sanitized] = count + 1
		if count > 0 {
			suffix := fmt.Sprintf("_%d", count+1)
			if len(sanitized)+len(suffix) > 64 {
				sanitized = sanitized[:64-len(suffix)]
			}
			sanitized += suffix
		}

		desc := strings.TrimSpace(tool.Description)
		if desc == "" {
			desc = fmt.Sprintf("MCP tool %s", rawName)
		}

		inSchema := tool.InputSchema
		if len(inSchema) == 0 {
			inSchema = map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			}
		} else {
			// Ensure top-level object schema compatibility
			cloned := make(map[string]any, len(inSchema)+2)
			for k, v := range inSchema {
				cloned[k] = v
			}
			if _, hasType := cloned["type"]; !hasType {
				cloned["type"] = "object"
			}
			if _, hasProps := cloned["properties"]; !hasProps {
				cloned["properties"] = map[string]any{}
			}
			inSchema = cloned
		}

		risk, confirm := classifyMCPToolRisk(tool)
		capID, err := newMCPCapabilityID()
		if err != nil {
			return nil, nil, err
		}

		normalized := capability.CanonicalCapability{
			ID:             capID,
			WorkspaceID:    workspaceID,
			ApplicationID:  appID,
			Name:           sanitized,
			Description:    desc,
			SourceProtocol: capability.SourceProtocol("mcp"),
			ExecutionMapping: capability.ExecutionMapping{
				MCPToolName: rawName,
				ReadOnlyHint: func() *bool {
					if tool.Annotations == nil {
						return nil
					}
					return tool.Annotations.ReadOnlyHint
				}(),
			},
			InputSchema:          inSchema,
			OutputSchema:         map[string]any{},
			RequiredPermissions:  []string{},
			RiskLevel:            risk,
			ConfirmationRequired: confirm,
			TimeoutMs:            capability.DefaultTimeoutMs,
			Enabled:              false,
			Status:               capability.StatusDraft,
			CreatedAt:            now,
			UpdatedAt:            now,
		}
		policy.ApplyRiskGuardrails(&normalized)
		out = append(out, normalized)
	}

	return out, warnings, nil
}

func newMCPCapabilityID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate capability id: %w", err)
	}
	return "cap_" + hex.EncodeToString(b[:]), nil
}
