package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"zel/internal/capability"
	"zel/internal/policy"
	"zel/internal/redact"

	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrToolNotFound = errors.New("mcp tool not found or not permitted")
	ErrAppNotFound  = errors.New("published application not found")
)

var vaultReferencePattern = regexp.MustCompile(`(?i)\bvault://[^\s"'<>]+`)

// PublishedCapability represents a live, published capability eligible for MCP discovery.
type PublishedCapability struct {
	WorkspaceID     string
	ApplicationID   string
	ApplicationSlug string
	ApplicationName string
	Capability      capability.CanonicalCapability
}

// ToolCatalogProvider loads published capabilities for a workspace, optionally scoped to an app slug.
type ToolCatalogProvider interface {
	ListPublishedCapabilities(ctx context.Context, workspaceID, appSlug string) ([]PublishedCapability, error)
}

// PGToolCatalog reads capability definitions from the current immutable published snapshot,
// while applying the live enabled flag as an immediate kill switch.
type PGToolCatalog struct {
	pool *pgxpool.Pool
}

func NewPGToolCatalog(pool *pgxpool.Pool) *PGToolCatalog {
	return &PGToolCatalog{pool: pool}
}

func (c *PGToolCatalog) ListPublishedCapabilities(ctx context.Context, workspaceID, appSlug string) ([]PublishedCapability, error) {
	if c == nil || c.pool == nil {
		return nil, fmt.Errorf("tool catalog database pool is not configured")
	}
	if strings.TrimSpace(workspaceID) == "" {
		return nil, fmt.Errorf("workspace_id is required")
	}

	rows, err := c.pool.Query(ctx, `
		SELECT app.workspace_id, app.id, app.slug, app.name, version.snapshot,
		       COALESCE((
		           SELECT jsonb_agg(jsonb_build_object('id', cap.id, 'name', cap.name) ORDER BY cap.id)
		           FROM capabilities cap
		           WHERE cap.workspace_id = app.workspace_id
		             AND cap.application_id = app.id
		             AND cap.enabled = TRUE
		       ), '[]'::jsonb)
		FROM applications app
		JOIN application_versions version
		  ON version.id = app.published_version_id
		 AND version.workspace_id = app.workspace_id
		 AND version.application_id = app.id
		WHERE app.workspace_id = $1
		  AND app.status = 'published'
		  AND ($2 = '' OR app.slug = $2)
		ORDER BY app.slug ASC
	`, workspaceID, strings.TrimSpace(appSlug))
	if err != nil {
		return nil, fmt.Errorf("query published MCP applications: %w", err)
	}
	defer rows.Close()

	var out []PublishedCapability
	foundApp := false
	for rows.Next() {
		foundApp = true
		var (
			workspace, applicationID, slug, name string
			snapshotRaw, enabledIDsRaw           []byte
		)
		if err := rows.Scan(&workspace, &applicationID, &slug, &name, &snapshotRaw, &enabledIDsRaw); err != nil {
			return nil, fmt.Errorf("scan published MCP application: %w", err)
		}

		var snapshot struct {
			Capabilities []capability.CanonicalCapability `json:"capabilities"`
		}
		if err := json.Unmarshal(snapshotRaw, &snapshot); err != nil {
			return nil, fmt.Errorf("decode published capability snapshot for application %s: %w", applicationID, err)
		}
		var enabledCapabilities []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(enabledIDsRaw, &enabledCapabilities); err != nil {
			return nil, fmt.Errorf("decode enabled capabilities for application %s: %w", applicationID, err)
		}
		enabled := make(map[string]string, len(enabledCapabilities))
		for _, current := range enabledCapabilities {
			enabled[current.ID] = current.Name
		}

		for _, cap := range snapshot.Capabilities {
			currentName, isEnabled := enabled[cap.ID]
			if !isEnabled {
				continue
			}
			cap.WorkspaceID = workspace
			cap.ApplicationID = applicationID
			// Live execution resolves by the current canonical name; retain the
			// published mapping/schema while keeping renamed tools callable.
			cap.Name = currentName
			out = append(out, PublishedCapability{
				WorkspaceID:     workspace,
				ApplicationID:   applicationID,
				ApplicationSlug: slug,
				ApplicationName: name,
				Capability:      cap,
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate published MCP capabilities: %w", err)
	}
	if strings.TrimSpace(appSlug) != "" && !foundApp {
		return nil, ErrAppNotFound
	}
	return out, nil
}

// DiscoverTools returns the deterministically ordered list of MCP tools permitted for the caller's scopes.
// Workspace-wide tool names are namespaced as <app_slug>__<capability_name>.
// Application-scoped tool names use only the capability name.
func DiscoverTools(
	ctx context.Context,
	provider ToolCatalogProvider,
	workspaceID, appSlug string,
	grantedScopes []string,
) ([]Tool, error) {
	return DiscoverToolsForAgent(ctx, provider, workspaceID, appSlug, grantedScopes, nil)
}

// DiscoverToolsForAgent applies both scope permissions and an optional
// application allowlist before projecting tools to an agent.
func DiscoverToolsForAgent(
	ctx context.Context,
	provider ToolCatalogProvider,
	workspaceID, appSlug string,
	grantedScopes, allowedApplicationIDs []string,
) ([]Tool, error) {
	if provider == nil {
		return nil, fmt.Errorf("tool catalog provider is not configured")
	}
	items, err := provider.ListPublishedCapabilities(ctx, workspaceID, appSlug)
	if err != nil {
		return nil, err
	}

	scopedToApp := strings.TrimSpace(appSlug) != ""
	tools := make([]Tool, 0, len(items))
	for _, item := range items {
		if !policy.IsApplicationAllowed(allowedApplicationIDs, item.ApplicationID) {
			continue
		}
		if !hasAllPermissions(grantedScopes, item.Capability.RequiredPermissions) {
			continue
		}

		name := item.Capability.Name
		description := strings.TrimSpace(item.Capability.Description)
		if !scopedToApp {
			name = item.ApplicationSlug + "__" + name
			if item.ApplicationName != "" {
				if description == "" {
					description = item.Capability.Name
				}
				description = fmt.Sprintf("[%s] %s", item.ApplicationName, description)
			}
		}

		inputSchema := item.Capability.InputSchema
		if len(inputSchema) == 0 {
			inputSchema = map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			}
		}
		safeSchema, ok := sanitizeSchemaNode(inputSchema, false).(map[string]any)
		if !ok {
			return nil, fmt.Errorf("sanitize input schema for capability %s", item.Capability.ID)
		}
		tools = append(tools, Tool{
			Name:        redact.String(name),
			Description: sanitizeToolText(description),
			InputSchema: safeSchema,
			Annotations: buildToolAnnotations(item.Capability),
		})
	}

	sort.Slice(tools, func(i, j int) bool {
		return tools[i].Name < tools[j].Name
	})
	return tools, nil
}

// ResolveToolTarget maps an incoming MCP tool name to its application slug and capability name.
func ResolveToolTarget(endpointAppSlug, mcpToolName string) (appSlug string, capName string, err error) {
	name := strings.TrimSpace(mcpToolName)
	if name == "" {
		return "", "", fmt.Errorf("%w: tool name is required", ErrToolNotFound)
	}
	if slug := strings.TrimSpace(endpointAppSlug); slug != "" {
		return slug, name, nil
	}

	parts := strings.SplitN(name, "__", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", "", fmt.Errorf("%w: workspace tool name must use <application_slug>__<capability_name>", ErrToolNotFound)
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), nil
}

func buildToolAnnotations(cap capability.CanonicalCapability) *ToolAnnotations {
	readOnly := false
	if cap.ExecutionMapping.ReadOnlyHint != nil {
		readOnly = *cap.ExecutionMapping.ReadOnlyHint
	} else {
		switch strings.ToUpper(strings.TrimSpace(cap.ExecutionMapping.Method)) {
		case "GET", "HEAD", "OPTIONS":
			readOnly = true
		}
	}

	risk := strings.ToLower(strings.TrimSpace(string(cap.RiskLevel)))
	destructive := risk == "high" || risk == "critical" ||
		strings.EqualFold(strings.TrimSpace(cap.ExecutionMapping.Method), "DELETE")
	openWorld := true
	return &ToolAnnotations{
		Title:           sanitizeToolText(cap.Name),
		ReadOnlyHint:    &readOnly,
		DestructiveHint: &destructive,
		IdempotentHint:  &readOnly,
		OpenWorldHint:   &openWorld,
	}
}

func sanitizeSchemaNode(value any, sensitiveProperty bool) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			normalized := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(key), "-", "_"))
			if sensitiveProperty && (normalized == "default" || normalized == "const" ||
				normalized == "example" || normalized == "examples" || normalized == "enum") {
				continue
			}
			if normalized == "properties" {
				properties, ok := child.(map[string]any)
				if !ok {
					out[key] = sanitizeSchemaNode(child, sensitiveProperty)
					continue
				}
				safeProperties := make(map[string]any, len(properties))
				for name, propertySchema := range properties {
					safeProperties[name] = sanitizeSchemaNode(propertySchema, sensitiveProperty || isSensitivePropertyName(name))
				}
				out[key] = safeProperties
				continue
			}
			out[key] = sanitizeSchemaNode(child, sensitiveProperty)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = sanitizeSchemaNode(child, sensitiveProperty)
		}
		return out
	case string:
		return sanitizeToolText(typed)
	default:
		return value
	}
}

func isSensitivePropertyName(name string) bool {
	switch strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "-", "_")) {
	case "token", "secret", "password", "passwd", "api_key", "apikey",
		"access_token", "refresh_token", "client_secret", "private_key",
		"authorization", "credential", "secret_key":
		return true
	default:
		return false
	}
}

func sanitizeToolText(text string) string {
	return redact.String(vaultReferencePattern.ReplaceAllString(text, redact.Placeholder))
}

func hasAllPermissions(granted, required []string) bool {
	for _, permission := range required {
		if !hasPermission(granted, permission) {
			return false
		}
	}
	return true
}

func hasPermission(granted []string, required string) bool {
	required = strings.TrimSpace(required)
	if required == "" {
		return true
	}
	for _, scope := range granted {
		scope = strings.TrimSpace(scope)
		if scope == "*" || scope == required {
			return true
		}
		if strings.HasSuffix(scope, ":*") && strings.HasPrefix(required, strings.TrimSuffix(scope, "*")) {
			return true
		}
	}
	return false
}
