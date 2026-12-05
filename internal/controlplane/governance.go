package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"zel/internal/capability"
	"zel/internal/policy"

	"github.com/jackc/pgx/v5"
)

// UpdateCapabilityInput defines mutable governance fields for a discovered capability.
type UpdateCapabilityInput struct {
	Name                 *string               `json:"name,omitempty"`
	Description          *string               `json:"description,omitempty"`
	InputSchema          map[string]any        `json:"input_schema,omitempty"`
	RequiredPermissions  *[]string             `json:"required_permissions,omitempty"`
	RiskLevel            *capability.RiskLevel `json:"risk_level,omitempty"`
	ConfirmationRequired *bool                 `json:"confirmation_required,omitempty"`
	TimeoutMs            *int                  `json:"timeout_ms,omitempty"`
	RateLimitRPM         *int                  `json:"rate_limit_rpm,omitempty"`
	ClearRateLimit       bool                  `json:"clear_rate_limit,omitempty"`
	Enabled              *bool                 `json:"enabled,omitempty"`
}

// PublishedConnectionSnapshot captures non-secret upstream connection metadata at publish time.
type PublishedConnectionSnapshot struct {
	ConnectionID string `json:"connection_id"`
	Protocol     string `json:"protocol"`
	Transport    string `json:"transport"`
	BaseURL      string `json:"base_url"`
	NetworkMode  string `json:"network_mode"`
	AuthType     string `json:"auth_type"`
}

// ApplicationVersionSnapshot is the immutable, point-in-time record of an approved application release.
type ApplicationVersionSnapshot struct {
	ApplicationID   string                           `json:"application_id"`
	ApplicationName string                           `json:"application_name"`
	Environment     string                           `json:"environment"`
	VersionNumber   int                              `json:"version_number"`
	Connection      PublishedConnectionSnapshot      `json:"connection"`
	Capabilities    []capability.CanonicalCapability `json:"capabilities"`
}

// PublishResult summarizes a newly published immutable application version.
type PublishResult struct {
	Application Application        `json:"application"`
	Version     ApplicationVersion `json:"version"`
}

// EnsureGovernanceSchema idempotently aligns columns and status constraints for Week 4 governance.
func (s *PostgresStore) EnsureGovernanceSchema(ctx context.Context) error {
	stmts := []string{
		`ALTER TABLE applications ADD COLUMN IF NOT EXISTS published_version_id TEXT`,
		`ALTER TABLE applications DROP CONSTRAINT IF EXISTS applications_status_check`,
		`ALTER TABLE capabilities ADD COLUMN IF NOT EXISTS timeout_ms INTEGER NOT NULL DEFAULT 15000 CHECK (timeout_ms >= 100 AND timeout_ms <= 60000)`,
		`ALTER TABLE capabilities ADD COLUMN IF NOT EXISTS rate_limit_rpm INTEGER NULL CHECK (rate_limit_rpm IS NULL OR rate_limit_rpm > 0)`,
		`ALTER TABLE applications ADD CONSTRAINT applications_status_check CHECK (status IN ('draft', 'configured', 'published', 'disabled'))`,
		`ALTER TABLE capabilities DROP CONSTRAINT IF EXISTS capabilities_status_check`,
		`ALTER TABLE capabilities ADD CONSTRAINT capabilities_status_check CHECK (status IN ('draft', 'approved', 'active', 'disabled'))`,
		`CREATE TABLE IF NOT EXISTS application_versions (
			id TEXT PRIMARY KEY,
			workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
			application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
			version_number INTEGER NOT NULL,
			snapshot JSONB NOT NULL,
			published_by TEXT NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (application_id, version_number)
		)`,
		`ALTER TABLE application_versions ADD COLUMN IF NOT EXISTS workspace_id TEXT`,
		`ALTER TABLE application_versions ADD COLUMN IF NOT EXISTS version_number INTEGER`,
		`ALTER TABLE application_versions ADD COLUMN IF NOT EXISTS snapshot JSONB`,
		`ALTER TABLE application_versions ADD COLUMN IF NOT EXISTS published_by TEXT`,
		`ALTER TABLE application_versions ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW()`,
	}
	for _, stmt := range stmts {
		if _, err := s.pool.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("ensure governance schema (%s): %w", stmt, err)
		}
	}
	return nil
}

// GetCapability returns full canonical metadata and schemas for a single capability in the workspace.
func (s *Service) GetCapability(ctx context.Context, workspaceID, developerID, capID string) (capability.CanonicalCapability, error) {
	pg, err := s.pgStore()
	if err != nil {
		return capability.CanonicalCapability{}, err
	}

	capObj, err := pg.GetCapabilityByID(ctx, workspaceID, capID)
	if err != nil {
		return capability.CanonicalCapability{}, err
	}

	if err := verifyAppAccess(ctx, pg.pool, workspaceID, developerID, capObj.ApplicationID); err != nil {
		return capability.CanonicalCapability{}, err
	}
	return capObj, nil
}

// UpdateCapability reviews and updates governance policies, schemas, and enabled status on a capability.
func (s *Service) UpdateCapability(ctx context.Context, workspaceID, developerID, capID string, in UpdateCapabilityInput) (capability.CanonicalCapability, error) {
	pg, err := s.pgStore()
	if err != nil {
		return capability.CanonicalCapability{}, err
	}
	if err := pg.EnsureGovernanceSchema(ctx); err != nil {
		return capability.CanonicalCapability{}, err
	}

	if in.Name == nil && in.Description == nil && in.InputSchema == nil &&
		in.RequiredPermissions == nil && in.RiskLevel == nil &&
		in.ConfirmationRequired == nil && in.TimeoutMs == nil &&
		in.RateLimitRPM == nil && !in.ClearRateLimit && in.Enabled == nil {
		return capability.CanonicalCapability{}, fmt.Errorf("%w: at least one field must be provided for update", ErrInvalidInput)
	}

	if in.TimeoutMs != nil {
		if *in.TimeoutMs < capability.MinTimeoutMs || *in.TimeoutMs > capability.MaxTimeoutMs {
			return capability.CanonicalCapability{}, fmt.Errorf("%w: timeout_ms must be between %d and %d", ErrInvalidInput, capability.MinTimeoutMs, capability.MaxTimeoutMs)
		}
	}
	if in.RateLimitRPM != nil && *in.RateLimitRPM <= 0 {
		return capability.CanonicalCapability{}, fmt.Errorf("%w: rate_limit_rpm must be greater than 0", ErrInvalidInput)
	}

	if in.RiskLevel != nil {
		switch *in.RiskLevel {
		case capability.RiskLow, capability.RiskMedium, capability.RiskHigh:
		default:
			return capability.CanonicalCapability{}, fmt.Errorf("%w: risk_level must be 'low', 'medium', 'high', or 'critical'", ErrInvalidInput)
		}
	}

	current, err := s.GetCapability(ctx, workspaceID, developerID, capID)
	if err != nil {
		return capability.CanonicalCapability{}, err
	}
	var callerRole string
	if err := pg.pool.QueryRow(ctx,
		`SELECT role FROM workspace_members WHERE workspace_id=$1 AND developer_id=$2`,
		workspaceID, developerID,
	).Scan(&callerRole); err != nil {
		return capability.CanonicalCapability{}, err
	}
	riskLevel := string(current.RiskLevel)
	if in.RiskLevel != nil {
		riskLevel = string(*in.RiskLevel)
	}
	if err := policy.ValidateRiskGuardrailChange(callerRole, riskLevel, in.Enabled, in.ConfirmationRequired); err != nil {
		return capability.CanonicalCapability{}, fmt.Errorf("%w: %v", ErrForbidden, err)
	}

	if in.InputSchema != nil {
		if err := validateCapabilityInputSchema(in.InputSchema); err != nil {
			return capability.CanonicalCapability{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
	}

	updated, err := pg.UpdateCapabilityGoverned(ctx, workspaceID, developerID, capID, in)
	if err != nil {
		return capability.CanonicalCapability{}, err
	}

	_ = pg.RecordAuditEvent(ctx, AuditEvent{
		WorkspaceID:   workspaceID,
		ApplicationID: &updated.ApplicationID,
		CapabilityID:  &updated.ID,
		ActorType:     "developer",
		ActorID:       developerID,
		Action:        "capability.updated",
		Decision:      "allow",
		Outcome:       "success",
		Metadata: map[string]any{
			"name":                  updated.Name,
			"risk_level":            updated.RiskLevel,
			"confirmation_required": updated.ConfirmationRequired,
			"enabled":               updated.Enabled,
			"status":                updated.Status,
		},
	})

	return updated, nil
}

// PublishApplication validates prerequisites, creates an immutable application_versions snapshot,
// and transitions the application status to 'published'.
func (s *Service) PublishApplication(ctx context.Context, workspaceID, developerID, appID string) (PublishResult, error) {
	pg, err := s.pgStore()
	if err != nil {
		return PublishResult{}, err
	}
	if err := pg.EnsureGovernanceSchema(ctx); err != nil {
		return PublishResult{}, err
	}

	res, err := pg.PublishApplicationTx(ctx, workspaceID, developerID, appID)
	if err != nil {
		return PublishResult{}, err
	}

	_ = pg.RecordAuditEvent(ctx, AuditEvent{
		WorkspaceID:   workspaceID,
		ApplicationID: &appID,
		ActorType:     "developer",
		ActorID:       developerID,
		Action:        "application.published",
		Decision:      "allow",
		Outcome:       "success",
		Metadata: map[string]any{
			"version_id":         res.Version.ID,
			"version_number":     res.Version.VersionNumber,
			"capabilities_count": len(res.Version.Snapshot.Capabilities),
		},
	})

	return res, nil
}

// UnpublishApplication transitions a published application back to 'configured' without mutating
// historical immutable snapshots in application_versions.
func (s *Service) UnpublishApplication(ctx context.Context, workspaceID, developerID, appID string) (Application, error) {
	pg, err := s.pgStore()
	if err != nil {
		return Application{}, err
	}
	if err := pg.EnsureGovernanceSchema(ctx); err != nil {
		return Application{}, err
	}

	app, err := pg.UnpublishApplicationTx(ctx, workspaceID, developerID, appID)
	if err != nil {
		return Application{}, err
	}

	_ = pg.RecordAuditEvent(ctx, AuditEvent{
		WorkspaceID:   workspaceID,
		ApplicationID: &appID,
		ActorType:     "developer",
		ActorID:       developerID,
		Action:        "application.unpublished",
		Decision:      "allow",
		Outcome:       "success",
		Metadata: map[string]any{
			"status": app.Status,
		},
	})

	return app, nil
}

func validateCapabilityInputSchema(schema map[string]any) error {
	if len(schema) == 0 {
		return errors.New("input_schema cannot be empty")
	}
	rawType, hasType := schema["type"].(string)
	if !hasType || strings.TrimSpace(rawType) != "object" {
		return errors.New("input_schema.type must be 'object'")
	}
	if rawProps, exists := schema["properties"]; exists && rawProps != nil {
		if _, ok := rawProps.(map[string]any); !ok {
			return errors.New("input_schema.properties must be an object")
		}
	}
	if rawReq, exists := schema["required"]; exists && rawReq != nil {
		list, ok := rawReq.([]any)
		if !ok {
			return errors.New("input_schema.required must be an array of strings")
		}
		for _, item := range list {
			if _, ok := item.(string); !ok {
				return errors.New("input_schema.required elements must be strings")
			}
		}
	}
	return nil
}

// --- PostgreSQL Governance Persistence ---

func (s *PostgresStore) GetCapabilityByID(ctx context.Context, workspaceID, capID string) (capability.CanonicalCapability, error) {
	var row capability.CanonicalCapability
	var protoStr, riskStr, statusStr string
	var rawMap, rawIn, rawOut, rawPerms []byte

	err := s.pool.QueryRow(ctx, `
		SELECT id, workspace_id, application_id, COALESCE(version_id, ''), name, description,
		       source_protocol, execution_mapping, input_schema, output_schema,
		       required_permissions, risk_level, confirmation_required, timeout_ms, rate_limit_rpm, enabled, status,
		       created_at, updated_at
		FROM capabilities
		WHERE workspace_id = $1 AND id = $2
	`, workspaceID, strings.TrimSpace(capID)).Scan(
		&row.ID, &row.WorkspaceID, &row.ApplicationID, &row.VersionID, &row.Name, &row.Description,
		&protoStr, &rawMap, &rawIn, &rawOut,
		&rawPerms, &riskStr, &row.ConfirmationRequired, &row.TimeoutMs, &row.RateLimitRPM, &row.Enabled, &statusStr,
		&row.CreatedAt, &row.UpdatedAt,
	)
	if err != nil {
		return capability.CanonicalCapability{}, mapDBError(err)
	}

	row.SourceProtocol = capability.SourceProtocol(protoStr)
	row.RiskLevel = capability.RiskLevel(riskStr)
	row.Status = capability.CapabilityStatus(statusStr)
	_ = json.Unmarshal(rawMap, &row.ExecutionMapping)
	_ = json.Unmarshal(rawIn, &row.InputSchema)
	_ = json.Unmarshal(rawOut, &row.OutputSchema)
	_ = json.Unmarshal(rawPerms, &row.RequiredPermissions)
	if row.RequiredPermissions == nil {
		row.RequiredPermissions = []string{}
	}
	return row, nil
}

func (s *PostgresStore) UpdateCapabilityGoverned(ctx context.Context, workspaceID, developerID, capID string, in UpdateCapabilityInput) (capability.CanonicalCapability, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return capability.CanonicalCapability{}, fmt.Errorf("begin update capability tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var current capability.CanonicalCapability
	var protoStr, riskStr, statusStr string
	var rawMap, rawIn, rawOut, rawPerms []byte

	err = tx.QueryRow(ctx, `
		SELECT id, workspace_id, application_id, COALESCE(version_id, ''), name, description,
		       source_protocol, execution_mapping, input_schema, output_schema,
		       required_permissions, risk_level, confirmation_required, timeout_ms, rate_limit_rpm, enabled, status,
		       created_at, updated_at
		FROM capabilities
		WHERE workspace_id = $1 AND id = $2
		FOR UPDATE
	`, workspaceID, strings.TrimSpace(capID)).Scan(
		&current.ID, &current.WorkspaceID, &current.ApplicationID, &current.VersionID, &current.Name, &current.Description,
		&protoStr, &rawMap, &rawIn, &rawOut,
		&rawPerms, &riskStr, &current.ConfirmationRequired, &current.TimeoutMs, &current.RateLimitRPM, &current.Enabled, &statusStr,
		&current.CreatedAt, &current.UpdatedAt,
	)
	if err != nil {
		return capability.CanonicalCapability{}, mapDBError(err)
	}

	current.SourceProtocol = capability.SourceProtocol(protoStr)
	current.RiskLevel = capability.RiskLevel(riskStr)
	current.Status = capability.CapabilityStatus(statusStr)
	_ = json.Unmarshal(rawMap, &current.ExecutionMapping)
	_ = json.Unmarshal(rawIn, &current.InputSchema)
	_ = json.Unmarshal(rawOut, &current.OutputSchema)
	_ = json.Unmarshal(rawPerms, &current.RequiredPermissions)

	if _, err := lockAppForMutation(ctx, tx, workspaceID, developerID, current.ApplicationID, AppRoleOwner, AppRoleMaintainer); err != nil {
		return capability.CanonicalCapability{}, err
	}

	if in.Name != nil {
		cleaned := capability.SanitizeCapabilityName(*in.Name)
		if cleaned == "" {
			return capability.CanonicalCapability{}, fmt.Errorf("%w: capability name cannot be empty", ErrInvalidInput)
		}
		current.Name = cleaned
	}
	if in.Description != nil {
		desc := strings.TrimSpace(*in.Description)
		if desc == "" {
			return capability.CanonicalCapability{}, fmt.Errorf("%w: description cannot be empty", ErrInvalidInput)
		}
		current.Description = desc
	}
	if in.InputSchema != nil {
		current.InputSchema = in.InputSchema
	}
	if in.RequiredPermissions != nil {
		cleanedPerms := make([]string, 0, len(*in.RequiredPermissions))
		for _, p := range *in.RequiredPermissions {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				cleanedPerms = append(cleanedPerms, trimmed)
			}
		}
		current.RequiredPermissions = cleanedPerms
	}
	if in.RiskLevel != nil {
		current.RiskLevel = *in.RiskLevel
	}
	if in.ConfirmationRequired != nil {
		current.ConfirmationRequired = *in.ConfirmationRequired
	}
	if in.TimeoutMs != nil {
		current.TimeoutMs = *in.TimeoutMs
	}
	if in.ClearRateLimit {
		current.RateLimitRPM = nil
	} else if in.RateLimitRPM != nil {
		val := *in.RateLimitRPM
		current.RateLimitRPM = &val
	}
	if in.Enabled != nil {
		current.Enabled = *in.Enabled
		if *in.Enabled {
			current.Status = capability.CapabilityStatus("approved")
		} else {
			current.Status = capability.CapabilityStatus("disabled")
		}
	}

	inBytes, err := json.Marshal(current.InputSchema)
	if err != nil {
		return capability.CanonicalCapability{}, fmt.Errorf("%w: marshal input_schema: %v", ErrInvalidInput, err)
	}
	perms := current.RequiredPermissions
	if perms == nil {
		perms = []string{}
	}
	permBytes, err := json.Marshal(perms)
	if err != nil {
		return capability.CanonicalCapability{}, fmt.Errorf("%w: marshal required_permissions: %v", ErrInvalidInput, err)
	}

	now := time.Now().UTC()
	var updated capability.CanonicalCapability
	var uProto, uRisk, uStatus string
	var uMap, uIn, uOut, uPerms []byte

	err = tx.QueryRow(ctx, `
		UPDATE capabilities
		SET name                  = $1,
		    description           = $2,
		    input_schema          = $3,
		    required_permissions  = $4,
		    risk_level            = $5,
		    confirmation_required = $6,
		    enabled               = $7,
		    status                = $8,
		    updated_at            = $9,
		    timeout_ms            = $10,
		    rate_limit_rpm        = $11
		WHERE workspace_id = $12 AND id = $13
		RETURNING id, workspace_id, application_id, COALESCE(version_id, ''), name, description,
		          source_protocol, execution_mapping, input_schema, output_schema,
		          required_permissions, risk_level, confirmation_required, timeout_ms, rate_limit_rpm, enabled, status,
		          created_at, updated_at
	`,
		current.Name, current.Description, inBytes, permBytes,
		string(current.RiskLevel), current.ConfirmationRequired, current.Enabled, string(current.Status),
		now, current.TimeoutMs, current.RateLimitRPM, workspaceID, current.ID,
	).Scan(
		&updated.ID, &updated.WorkspaceID, &updated.ApplicationID, &updated.VersionID, &updated.Name, &updated.Description,
		&uProto, &uMap, &uIn, &uOut,
		&uPerms, &uRisk, &updated.ConfirmationRequired, &updated.TimeoutMs, &updated.RateLimitRPM, &updated.Enabled, &uStatus,
		&updated.CreatedAt, &updated.UpdatedAt,
	)
	if err != nil {
		return capability.CanonicalCapability{}, mapDBError(err)
	}

	updated.SourceProtocol = capability.SourceProtocol(uProto)
	updated.RiskLevel = capability.RiskLevel(uRisk)
	updated.Status = capability.CapabilityStatus(uStatus)
	_ = json.Unmarshal(uMap, &updated.ExecutionMapping)
	_ = json.Unmarshal(uIn, &updated.InputSchema)
	_ = json.Unmarshal(uOut, &updated.OutputSchema)
	_ = json.Unmarshal(uPerms, &updated.RequiredPermissions)

	if err := tx.Commit(ctx); err != nil {
		return capability.CanonicalCapability{}, fmt.Errorf("commit update capability tx: %w", err)
	}
	return updated, nil
}

func (s *PostgresStore) PublishApplicationTx(ctx context.Context, workspaceID, developerID, appID string) (PublishResult, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return PublishResult{}, fmt.Errorf("begin publish application tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	app, err := lockAppForMutation(ctx, tx, workspaceID, developerID, appID, AppRoleOwner, AppRoleMaintainer)
	if err != nil {
		return PublishResult{}, err
	}

	// 1. Verify upstream connection exists (and attached credential is not revoked).
	var connSnap PublishedConnectionSnapshot
	var credID *string
	err = tx.QueryRow(ctx, `
		SELECT id, protocol, transport, base_url, network_mode, auth_type, credential_id
		FROM connections
		WHERE workspace_id = $1 AND application_id = $2
	`, workspaceID, appID).Scan(
		&connSnap.ConnectionID, &connSnap.Protocol, &connSnap.Transport,
		&connSnap.BaseURL, &connSnap.NetworkMode, &connSnap.AuthType, &credID,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PublishResult{}, fmt.Errorf("%w: cannot publish application without a configured upstream connection", ErrInvalidInput)
		}
		return PublishResult{}, mapDBError(err)
	}

	if credID != nil && *credID != "" {
		var revokedAt *time.Time
		err := tx.QueryRow(ctx, `
			SELECT revoked_at FROM credentials
			WHERE workspace_id = $1 AND application_id = $2 AND id = $3
		`, workspaceID, appID, *credID).Scan(&revokedAt)
		if err != nil {
			return PublishResult{}, fmt.Errorf("%w: attached vault credential not found", ErrInvalidInput)
		}
		if revokedAt != nil {
			return PublishResult{}, fmt.Errorf("%w: attached vault credential has been revoked; rotate or replace it before publishing", ErrInvalidInput)
		}
	}

	// 2. Load all enabled capabilities for this application.
	rows, err := tx.Query(ctx, `
		SELECT id, workspace_id, application_id, COALESCE(version_id, ''), name, description,
		       source_protocol, execution_mapping, input_schema, output_schema,
		       required_permissions, risk_level, confirmation_required, timeout_ms, rate_limit_rpm, enabled, status,
		       created_at, updated_at
		FROM capabilities
		WHERE workspace_id = $1 AND application_id = $2 AND enabled = TRUE
		ORDER BY name ASC
	`, workspaceID, appID)
	if err != nil {
		return PublishResult{}, mapDBError(err)
	}

	enabledCaps := make([]capability.CanonicalCapability, 0)
	for rows.Next() {
		var c capability.CanonicalCapability
		var protoStr, riskStr, statusStr string
		var rawMap, rawIn, rawOut, rawPerms []byte
		if err := rows.Scan(
			&c.ID, &c.WorkspaceID, &c.ApplicationID, &c.VersionID, &c.Name, &c.Description,
			&protoStr, &rawMap, &rawIn, &rawOut,
			&rawPerms, &riskStr, &c.ConfirmationRequired, &c.TimeoutMs, &c.RateLimitRPM, &c.Enabled, &statusStr,
			&c.CreatedAt, &c.UpdatedAt,
		); err != nil {
			rows.Close()
			return PublishResult{}, mapDBError(err)
		}
		c.SourceProtocol = capability.SourceProtocol(protoStr)
		c.RiskLevel = capability.RiskLevel(riskStr)
		c.Status = capability.CapabilityStatus("approved")
		_ = json.Unmarshal(rawMap, &c.ExecutionMapping)
		_ = json.Unmarshal(rawIn, &c.InputSchema)
		_ = json.Unmarshal(rawOut, &c.OutputSchema)
		_ = json.Unmarshal(rawPerms, &c.RequiredPermissions)
		if c.RequiredPermissions == nil {
			c.RequiredPermissions = []string{}
		}
		enabledCaps = append(enabledCaps, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return PublishResult{}, mapDBError(err)
	}

	if len(enabledCaps) == 0 {
		return PublishResult{}, fmt.Errorf("%w: cannot publish application without at least one enabled capability", ErrInvalidInput)
	}

	// 3. Determine next monotonically increasing version number.
	var nextVersion int
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(MAX(version_number), 0) + 1
		FROM application_versions
		WHERE application_id = $1
	`, appID).Scan(&nextVersion); err != nil {
		return PublishResult{}, mapDBError(err)
	}

	verID, err := NewID("ver")
	if err != nil {
		return PublishResult{}, err
	}
	for i := range enabledCaps {
		enabledCaps[i].VersionID = verID
	}

	snapshot := ApplicationVersionSnapshot{
		ApplicationID:   app.ID,
		ApplicationName: app.Name,
		Environment:     app.Environment,
		VersionNumber:   nextVersion,
		Connection:      connSnap,
		Capabilities:    enabledCaps,
	}
	snapBytes, err := json.Marshal(snapshot)
	if err != nil {
		return PublishResult{}, fmt.Errorf("marshal version snapshot: %w", err)
	}

	now := time.Now().UTC()
	var ver ApplicationVersion
	err = tx.QueryRow(ctx, `
		INSERT INTO application_versions (
			id, workspace_id, application_id, version_number, snapshot, published_by, created_by, created_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $6, $7)
		RETURNING id, workspace_id, application_id, version_number, published_by, created_at
	`, verID, workspaceID, appID, nextVersion, snapBytes, developerID, now).Scan(
		&ver.ID, &ver.WorkspaceID, &ver.ApplicationID, &ver.VersionNumber, &ver.PublishedBy, &ver.CreatedAt,
	)
	if err != nil {
		return PublishResult{}, mapDBError(err)
	}
	ver.Snapshot = &snapshot
	ver.CreatedBy = developerID

	// 4. Bind enabled capabilities to verID and transition application to 'published'.
	if _, err := tx.Exec(ctx, `
		UPDATE capabilities
		SET version_id = $1, status = 'approved', updated_at = $2
		WHERE workspace_id = $3 AND application_id = $4 AND enabled = TRUE
	`, verID, now, workspaceID, appID); err != nil {
		return PublishResult{}, mapDBError(err)
	}

	var pubApp Application
	var pubStatus string
	err = tx.QueryRow(ctx, `
		UPDATE applications
		SET status = 'published', published_version_id = $1, updated_at = $2
		WHERE workspace_id = $3 AND id = $4
		RETURNING id, workspace_id, name, description, environment, status, created_at, updated_at
	`, verID, now, workspaceID, appID).Scan(
		&pubApp.ID, &pubApp.WorkspaceID, &pubApp.Name, &pubApp.Description,
		&pubApp.Environment, &pubStatus, &pubApp.CreatedAt, &pubApp.UpdatedAt,
	)
	if err != nil {
		return PublishResult{}, mapDBError(err)
	}
	pubApp.Status = AppStatus(pubStatus)

	if err := tx.Commit(ctx); err != nil {
		return PublishResult{}, fmt.Errorf("commit publish application tx: %w", err)
	}

	return PublishResult{
		Application: pubApp,
		Version:     ver,
	}, nil
}

func (s *PostgresStore) UnpublishApplicationTx(ctx context.Context, workspaceID, developerID, appID string) (Application, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Application{}, fmt.Errorf("begin unpublish application tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := lockAppForMutation(ctx, tx, workspaceID, developerID, appID, AppRoleOwner, AppRoleMaintainer); err != nil {
		return Application{}, err
	}

	now := time.Now().UTC()
	var updated Application
	var statusStr string
	err = tx.QueryRow(ctx, `
		UPDATE applications
		SET status = 'configured', published_version_id = NULL, updated_at = $1
		WHERE workspace_id = $2 AND id = $3
		RETURNING id, workspace_id, name, description, environment, status, created_at, updated_at
	`, now, workspaceID, appID).Scan(
		&updated.ID, &updated.WorkspaceID, &updated.Name, &updated.Description,
		&updated.Environment, &statusStr, &updated.CreatedAt, &updated.UpdatedAt,
	)
	if err != nil {
		return Application{}, mapDBError(err)
	}
	updated.Status = AppStatus(statusStr)

	if err := tx.Commit(ctx); err != nil {
		return Application{}, fmt.Errorf("commit unpublish application tx: %w", err)
	}
	return updated, nil
}
