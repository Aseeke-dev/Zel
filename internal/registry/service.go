package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"zel/internal/capability"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalidFilter = errors.New("invalid registry query filter")
	ErrNotFound      = errors.New("registry resource not found")
)

// ApplicationFilter controls querying workspace applications in the discovery registry.
type ApplicationFilter struct {
	Query       string // case-insensitive search on name, slug, or description
	Protocol    string // optional: "rest" | "mcp"
	Environment string // optional: "production" | "staging" | "development"
	Status      string // optional: "published" (default), "configured", "draft", "all"
	Limit       int
	Offset      int
}

// CapabilityFilter controls querying normalized capabilities in the discovery registry.
type CapabilityFilter struct {
	Query                string // case-insensitive search on capability name, description, or app name
	ApplicationID        string // optional: filter by application ID or slug
	Protocol             string // optional: "rest" | "mcp"
	RiskLevel            string // optional: "low" | "medium" | "high"
	Enabled              *bool  // nil defaults to true unless IncludeUnpublished is set
	EnabledAll           bool   // when true, returns both enabled and disabled capabilities
	ConfirmationRequired *bool  // optional filter on confirmation_required
	IncludeUnpublished   bool   // when false (default), restricts to published applications
	Limit                int
	Offset               int
}

// RegistryApplication is the secret-free discovery summary of a registered application.
type RegistryApplication struct {
	ID                       string    `json:"id"`
	Name                     string    `json:"name"`
	Slug                     string    `json:"slug"`
	Description              string    `json:"description"`
	Environment              string    `json:"environment"`
	Status                   string    `json:"status"`
	Protocol                 string    `json:"protocol,omitempty"`
	Transport                string    `json:"transport,omitempty"`
	AuthType                 string    `json:"auth_type,omitempty"`
	HealthStatus             string    `json:"health_status,omitempty"`
	PublishedVersionID       string    `json:"published_version_id,omitempty"`
	PublishedVersionNumber   *int      `json:"published_version_number,omitempty"`
	EnabledCapabilitiesCount int       `json:"enabled_capabilities_count"`
	TotalCapabilitiesCount   int       `json:"total_capabilities_count"`
	UpdatedAt                time.Time `json:"updated_at"`
}

// RegistryCapability is the protocol-normalized, secret-free capability record returned to agents and developers.
type RegistryCapability struct {
	ID                   string                      `json:"id"`
	ApplicationID        string                      `json:"application_id"`
	ApplicationName      string                      `json:"application_name"`
	ApplicationSlug      string                      `json:"application_slug"`
	ApplicationStatus    string                      `json:"application_status"`
	Environment          string                      `json:"environment"`
	VersionID            string                      `json:"version_id,omitempty"`
	VersionNumber        *int                        `json:"version_number,omitempty"`
	Name                 string                      `json:"name"`
	Description          string                      `json:"description"`
	SourceProtocol       capability.SourceProtocol   `json:"source_protocol"`
	Target               string                      `json:"target"`
	InputSchema          map[string]any              `json:"input_schema"`
	OutputSchema         map[string]any              `json:"output_schema"`
	RequiredPermissions  []string                    `json:"required_permissions"`
	RiskLevel            capability.RiskLevel        `json:"risk_level"`
	ConfirmationRequired bool                        `json:"confirmation_required"`
	Enabled              bool                        `json:"enabled"`
	Status               capability.CapabilityStatus `json:"status"`
	UpdatedAt            time.Time                   `json:"updated_at"`
}

// Service provides tenant-scoped read queries over registered applications and capabilities.
type Service struct {
	pool *pgxpool.Pool
}

// NewService constructs a Registry Service backed by PostgreSQL.
func NewService(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool}
}

// ListApplications returns secret-free application metadata scoped strictly to workspaceID.
func (s *Service) ListApplications(ctx context.Context, workspaceID string, filter ApplicationFilter) ([]RegistryApplication, error) {
	if strings.TrimSpace(workspaceID) == "" {
		return nil, fmt.Errorf("%w: workspace_id is required", ErrInvalidFilter)
	}

	limit := clampLimit(filter.Limit, 50, 200)
	offset := max(filter.Offset, 0)

	where := []string{"a.workspace_id = $1"}
	args := []any{workspaceID}
	argIdx := 2

	status := strings.ToLower(strings.TrimSpace(filter.Status))
	if status == "" {
		status = "published"
	}
	switch status {
	case "all":
		// no status filter
	case "published", "configured", "draft", "unpublished":
		where = append(where, "a.status = $"+strconv.Itoa(argIdx))
		args = append(args, status)
		argIdx++
	default:
		return nil, fmt.Errorf("%w: unsupported status %q", ErrInvalidFilter, filter.Status)
	}

	if proto := strings.ToLower(strings.TrimSpace(filter.Protocol)); proto != "" {
		if proto != "rest" && proto != "mcp" {
			return nil, fmt.Errorf("%w: protocol must be 'rest' or 'mcp'", ErrInvalidFilter)
		}
		where = append(where, "conn.protocol = $"+strconv.Itoa(argIdx))
		args = append(args, proto)
		argIdx++
	}

	if env := strings.ToLower(strings.TrimSpace(filter.Environment)); env != "" {
		where = append(where, "a.environment = $"+strconv.Itoa(argIdx))
		args = append(args, env)
		argIdx++
	}

	if q := strings.TrimSpace(filter.Query); q != "" {
		pattern := "%" + q + "%"
		where = append(where, fmt.Sprintf("(a.name ILIKE $%d OR trim(both '-' from regexp_replace(lower(a.name), '[^a-z0-9]+', '-', 'g')) ILIKE $%d OR a.description ILIKE $%d)", argIdx, argIdx, argIdx))
		args = append(args, pattern)
		argIdx++
	}

	query := fmt.Sprintf(`
		SELECT
			a.id,
			a.name,
			trim(both '-' from regexp_replace(lower(a.name), '[^a-z0-9]+', '-', 'g')) AS slug,
			COALESCE(a.description, ''),
			a.environment,
			a.status,
			COALESCE(conn.protocol, ''),
			COALESCE(conn.transport, ''),
			COALESCE(conn.auth_type, ''),
			COALESCE(conn.health_status, ''),
			COALESCE(a.published_version_id, ''),
			ver.version_number,
			COALESCE(cap_stats.enabled_count, 0),
			COALESCE(cap_stats.total_count, 0),
			a.updated_at
		FROM applications a
		LEFT JOIN connections conn
			ON conn.application_id = a.id AND conn.workspace_id = a.workspace_id
		LEFT JOIN application_versions ver
			ON ver.id = a.published_version_id AND ver.workspace_id = a.workspace_id
		LEFT JOIN LATERAL (
			SELECT
				COUNT(*) FILTER (WHERE c.enabled = TRUE) AS enabled_count,
				COUNT(*) AS total_count
			FROM capabilities c
			WHERE c.application_id = a.id AND c.workspace_id = a.workspace_id
		) cap_stats ON TRUE
		WHERE %s
		ORDER BY a.updated_at DESC, a.name ASC
		LIMIT $%d OFFSET $%d
	`, strings.Join(where, " AND "), argIdx, argIdx+1)

	args = append(args, limit, offset)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query registry applications: %w", err)
	}
	defer rows.Close()

	out := make([]RegistryApplication, 0)
	for rows.Next() {
		var item RegistryApplication
		if err := rows.Scan(
			&item.ID,
			&item.Name,
			&item.Slug,
			&item.Description,
			&item.Environment,
			&item.Status,
			&item.Protocol,
			&item.Transport,
			&item.AuthType,
			&item.HealthStatus,
			&item.PublishedVersionID,
			&item.PublishedVersionNumber,
			&item.EnabledCapabilitiesCount,
			&item.TotalCapabilitiesCount,
			&item.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan registry application: %w", err)
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate registry applications: %w", err)
	}
	return out, nil
}

// ListCapabilities returns protocol-normalized capabilities scoped strictly to workspaceID.
func (s *Service) ListCapabilities(ctx context.Context, workspaceID string, filter CapabilityFilter) ([]RegistryCapability, error) {
	if strings.TrimSpace(workspaceID) == "" {
		return nil, fmt.Errorf("%w: workspace_id is required", ErrInvalidFilter)
	}

	limit := clampLimit(filter.Limit, 100, 500)
	offset := max(filter.Offset, 0)

	where := []string{"c.workspace_id = $1", "a.workspace_id = $1"}
	args := []any{workspaceID}
	argIdx := 2

	if !filter.IncludeUnpublished {
		where = append(where, "a.status = 'published'")
	}

	if !filter.EnabledAll {
		enabledVal := true
		if filter.Enabled != nil {
			enabledVal = *filter.Enabled
		}
		where = append(where, "c.enabled = $"+strconv.Itoa(argIdx))
		args = append(args, enabledVal)
		argIdx++
	}

	if appRef := strings.TrimSpace(filter.ApplicationID); appRef != "" {
		where = append(where, fmt.Sprintf("(a.id = $%d OR trim(both '-' from regexp_replace(lower(a.name), '[^a-z0-9]+', '-', 'g')) = $%d)", argIdx, argIdx))
		args = append(args, appRef)
		argIdx++
	}

	if proto := strings.ToLower(strings.TrimSpace(filter.Protocol)); proto != "" {
		if proto != "rest" && proto != "mcp" {
			return nil, fmt.Errorf("%w: protocol must be 'rest' or 'mcp'", ErrInvalidFilter)
		}
		where = append(where, "c.source_protocol = $"+strconv.Itoa(argIdx))
		args = append(args, proto)
		argIdx++
	}

	if risk := strings.ToLower(strings.TrimSpace(filter.RiskLevel)); risk != "" {
		switch capability.RiskLevel(risk) {
		case capability.RiskLow, capability.RiskMedium, capability.RiskHigh:
		default:
			return nil, fmt.Errorf("%w: risk_level must be 'low', 'medium', or 'high'", ErrInvalidFilter)
		}
		where = append(where, "c.risk_level = $"+strconv.Itoa(argIdx))
		args = append(args, risk)
		argIdx++
	}

	if filter.ConfirmationRequired != nil {
		where = append(where, "c.confirmation_required = $"+strconv.Itoa(argIdx))
		args = append(args, *filter.ConfirmationRequired)
		argIdx++
	}

	if q := strings.TrimSpace(filter.Query); q != "" {
		pattern := "%" + q + "%"
		where = append(where, fmt.Sprintf("(c.name ILIKE $%d OR c.description ILIKE $%d OR a.name ILIKE $%d)", argIdx, argIdx, argIdx))
		args = append(args, pattern)
		argIdx++
	}

	query := fmt.Sprintf(`
		SELECT
			c.id,
			c.application_id,
			a.name,
			trim(both '-' from regexp_replace(lower(a.name), '[^a-z0-9]+', '-', 'g')) AS slug,
			a.status,
			a.environment,
			COALESCE(c.version_id, ''),
			ver.version_number,
			c.name,
			COALESCE(c.description, ''),
			c.source_protocol,
			c.execution_mapping,
			c.input_schema,
			c.output_schema,
			c.required_permissions,
			c.risk_level,
			c.confirmation_required,
			c.enabled,
			c.status,
			c.updated_at
		FROM capabilities c
		INNER JOIN applications a
			ON a.id = c.application_id AND a.workspace_id = c.workspace_id
		LEFT JOIN application_versions ver
			ON ver.id = c.version_id AND ver.workspace_id = c.workspace_id
		WHERE %s
		ORDER BY a.name ASC, c.name ASC
		LIMIT $%d OFFSET $%d
	`, strings.Join(where, " AND "), argIdx, argIdx+1)

	args = append(args, limit, offset)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query registry capabilities: %w", err)
	}
	defer rows.Close()

	out := make([]RegistryCapability, 0)
	for rows.Next() {
		item, err := scanRegistryCapability(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate registry capabilities: %w", err)
	}
	return out, nil
}

// GetCapability returns a single normalized capability from the workspace registry by ID.
func (s *Service) GetCapability(ctx context.Context, workspaceID, capabilityID string) (RegistryCapability, error) {
	if strings.TrimSpace(workspaceID) == "" || strings.TrimSpace(capabilityID) == "" {
		return RegistryCapability{}, fmt.Errorf("%w: workspace_id and capability_id are required", ErrInvalidFilter)
	}

	row := s.pool.QueryRow(ctx, `
		SELECT
			c.id,
			c.application_id,
			a.name,
			trim(both '-' from regexp_replace(lower(a.name), '[^a-z0-9]+', '-', 'g')) AS slug,
			a.status,
			a.environment,
			COALESCE(c.version_id, ''),
			ver.version_number,
			c.name,
			COALESCE(c.description, ''),
			c.source_protocol,
			c.execution_mapping,
			c.input_schema,
			c.output_schema,
			c.required_permissions,
			c.risk_level,
			c.confirmation_required,
			c.enabled,
			c.status,
			c.updated_at
		FROM capabilities c
		INNER JOIN applications a
			ON a.id = c.application_id AND a.workspace_id = c.workspace_id
		LEFT JOIN application_versions ver
			ON ver.id = c.version_id AND ver.workspace_id = c.workspace_id
		WHERE c.workspace_id = $1 AND c.id = $2
	`, workspaceID, strings.TrimSpace(capabilityID))

	item, err := scanRegistryCapability(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RegistryCapability{}, ErrNotFound
		}
		return RegistryCapability{}, err
	}
	return item, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRegistryCapability(r rowScanner) (RegistryCapability, error) {
	var item RegistryCapability
	var protoStr, riskStr, statusStr string
	var rawMap, rawIn, rawOut, rawPerms []byte

	if err := r.Scan(
		&item.ID,
		&item.ApplicationID,
		&item.ApplicationName,
		&item.ApplicationSlug,
		&item.ApplicationStatus,
		&item.Environment,
		&item.VersionID,
		&item.VersionNumber,
		&item.Name,
		&item.Description,
		&protoStr,
		&rawMap,
		&rawIn,
		&rawOut,
		&rawPerms,
		&riskStr,
		&item.ConfirmationRequired,
		&item.Enabled,
		&statusStr,
		&item.UpdatedAt,
	); err != nil {
		return RegistryCapability{}, err
	}

	item.SourceProtocol = capability.SourceProtocol(protoStr)
	item.RiskLevel = capability.RiskLevel(riskStr)
	item.Status = capability.CapabilityStatus(statusStr)

	var mapping capability.ExecutionMapping
	_ = json.Unmarshal(rawMap, &mapping)
	if item.SourceProtocol == capability.SourceProtocol("rest") {
		item.Target = strings.TrimSpace(mapping.Method + " " + mapping.Path)
	} else {
		item.Target = strings.TrimSpace(mapping.MCPToolName)
	}

	item.InputSchema = map[string]any{}
	if len(rawIn) > 0 {
		_ = json.Unmarshal(rawIn, &item.InputSchema)
	}
	item.OutputSchema = map[string]any{}
	if len(rawOut) > 0 {
		_ = json.Unmarshal(rawOut, &item.OutputSchema)
	}
	item.RequiredPermissions = []string{}
	if len(rawPerms) > 0 {
		_ = json.Unmarshal(rawPerms, &item.RequiredPermissions)
	}

	return item, nil
}

func clampLimit(val, def, maxVal int) int {
	if val <= 0 {
		return def
	}
	if val > maxVal {
		return maxVal
	}
	return val
}
