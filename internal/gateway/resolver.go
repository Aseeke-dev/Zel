package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"zel/internal/capability"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Resolver loads execution targets for the Data Plane without calling internal/registry.
type Resolver struct {
	pool *pgxpool.Pool
}

func NewResolver(pool *pgxpool.Pool) *Resolver {
	return &Resolver{pool: pool}
}

type versionSnapshotPayload struct {
	Application struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Slug        string `json:"slug"`
		Environment string `json:"environment"`
	} `json:"application"`
	Connection   ResolvedConnection               `json:"connection"`
	Capabilities []capability.CanonicalCapability `json:"capabilities"`
}

// Resolve locates the target capability and upstream connection within the tenant workspace.
//   - ModeLive: loads the immutable published snapshot from `application_versions`, while checking
//     live `applications.status`, `capabilities.enabled`, and `credentials.revoked_at` for instant kill-switch enforcement.
//   - ModeTest: loads directly from mutable `capabilities` and `connections` rows so owners/maintainers
//     can test draft or disabled capabilities prior to publication.
func (r *Resolver) Resolve(ctx context.Context, req ResolveRequest) (ResolvedTarget, error) {
	if strings.TrimSpace(req.WorkspaceID) == "" {
		return ResolvedTarget{}, fmt.Errorf("%w: workspace_id is required", ErrInvalidInput)
	}
	if req.CapabilityID == "" && (req.ApplicationSlug == "" || req.CapabilityName == "") {
		return ResolvedTarget{}, fmt.Errorf("%w: capability_id or (application and capability) is required", ErrInvalidInput)
	}
	if req.Mode == "" {
		req.Mode = ModeLive
	}
	if req.Mode != ModeLive && req.Mode != ModeTest {
		return ResolvedTarget{}, fmt.Errorf("%w: unsupported execution mode %q", ErrInvalidInput, req.Mode)
	}

	if req.Mode == ModeTest {
		return r.resolveTestTarget(ctx, req)
	}
	return r.resolveLiveTarget(ctx, req)
}

func (r *Resolver) resolveLiveTarget(ctx context.Context, req ResolveRequest) (ResolvedTarget, error) {
	var (
		capID         string
		capEnabled    bool
		appID         string
		appName       string
		appSlug       string
		appStatus     string
		pubVersionID  *string
		versionNumber *int
		snapshotRaw   []byte
		liveConnID    *string
		liveCredID    *string
		credRevoked   bool
	)

	var query string
	var args []any

	if req.CapabilityID != "" {
		query = `
			SELECT
				c.id,
				c.enabled,
				a.id,
				a.name,
				a.slug,
				a.status,
				a.published_version_id,
				av.version_number,
				av.snapshot,
				conn.id,
				conn.credential_id,
				COALESCE(cred.revoked_at IS NOT NULL, FALSE)
			FROM capabilities c
			JOIN applications a
				ON a.id = c.application_id AND a.workspace_id = c.workspace_id
			LEFT JOIN application_versions av
				ON av.id = a.published_version_id AND av.workspace_id = a.workspace_id
			LEFT JOIN connections conn
				ON conn.application_id = a.id AND conn.workspace_id = a.workspace_id
			LEFT JOIN credentials cred
				ON cred.id = conn.credential_id AND cred.workspace_id = conn.workspace_id
			WHERE c.workspace_id = $1 AND c.id = $2
		`
		args = []any{req.WorkspaceID, req.CapabilityID}
	} else {
		query = `
			SELECT
				c.id,
				c.enabled,
				a.id,
				a.name,
				a.slug,
				a.status,
				a.published_version_id,
				av.version_number,
				av.snapshot,
				conn.id,
				conn.credential_id,
				COALESCE(cred.revoked_at IS NOT NULL, FALSE)
			FROM applications a
			JOIN capabilities c
				ON c.application_id = a.id AND c.workspace_id = a.workspace_id
			LEFT JOIN application_versions av
				ON av.id = a.published_version_id AND av.workspace_id = a.workspace_id
			LEFT JOIN connections conn
				ON conn.application_id = a.id AND conn.workspace_id = a.workspace_id
			LEFT JOIN credentials cred
				ON cred.id = conn.credential_id AND cred.workspace_id = conn.workspace_id
			WHERE a.workspace_id = $1 AND a.slug = $2 AND c.name = $3
		`
		args = []any{req.WorkspaceID, req.ApplicationSlug, req.CapabilityName}
	}

	err := r.pool.QueryRow(ctx, query, args...).Scan(
		&capID,
		&capEnabled,
		&appID,
		&appName,
		&appSlug,
		&appStatus,
		&pubVersionID,
		&versionNumber,
		&snapshotRaw,
		&liveConnID,
		&liveCredID,
		&credRevoked,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ResolvedTarget{}, ErrNotFound
		}
		return ResolvedTarget{}, fmt.Errorf("resolve live capability: %w", err)
	}

	if appStatus != "published" || pubVersionID == nil || len(snapshotRaw) == 0 {
		return ResolvedTarget{}, ErrNotPublished
	}
	if !capEnabled {
		return ResolvedTarget{}, ErrCapabilityDisabled
	}
	if liveConnID == nil {
		return ResolvedTarget{}, ErrConnectionMissing
	}
	if credRevoked {
		return ResolvedTarget{}, ErrCredentialRevoked
	}

	var snap versionSnapshotPayload
	if err := json.Unmarshal(snapshotRaw, &snap); err != nil {
		return ResolvedTarget{}, fmt.Errorf("unmarshal version snapshot %s: %w", *pubVersionID, err)
	}
	if snap.Connection.BaseURL == "" {
		return ResolvedTarget{}, ErrConnectionMissing
	}

	// Keep live credential reference synchronized in case the connection's credential was rotated/reassigned.
	if liveCredID != nil {
		snap.Connection.CredentialID = liveCredID
	}

	var matched *capability.CanonicalCapability
	for i := range snap.Capabilities {
		if snap.Capabilities[i].ID == capID {
			matched = &snap.Capabilities[i]
			break
		}
	}
	if matched == nil {
		return ResolvedTarget{}, fmt.Errorf("%w: capability %s is not included in published version %s", ErrNotPublished, capID, *pubVersionID)
	}

	if matched.TimeoutMs <= 0 {
		matched.TimeoutMs = capability.DefaultTimeoutMs
	}

	return ResolvedTarget{
		WorkspaceID:     req.WorkspaceID,
		ApplicationID:   appID,
		ApplicationName: appName,
		ApplicationSlug: appSlug,
		AppStatus:       appStatus,
		VersionID:       pubVersionID,
		VersionNumber:   versionNumber,
		Mode:            ModeLive,
		Capability:      *matched,
		Connection:      snap.Connection,
	}, nil
}

func (r *Resolver) resolveTestTarget(ctx context.Context, req ResolveRequest) (ResolvedTarget, error) {
	var (
		c            capability.CanonicalCapability
		execMapRaw   []byte
		inSchemaRaw  []byte
		outSchemaRaw []byte
		permsRaw     []byte
		appName      string
		appSlug      string
		appStatus    string
		pubVersionID *string
		connID       *string
		connProto    *string
		connTrans    *string
		connBaseURL  *string
		connNetMode  *string
		connAuthType *string
		connAuthCfg  []byte
		connCredID   *string
		connHealth   *string
		credRevoked  bool
	)

	var query string
	var args []any

	if req.CapabilityID != "" {
		query = `
			SELECT
				c.id, c.workspace_id, c.application_id, c.version_id, c.name, c.description,
				c.source_protocol, c.execution_mapping, c.input_schema, c.output_schema,
				c.required_permissions, c.risk_level, c.confirmation_required,
				c.timeout_ms, c.rate_limit_rpm, c.enabled, c.status, c.created_at, c.updated_at,
				a.name, a.slug, a.status, a.published_version_id,
				conn.id, conn.protocol, conn.transport, conn.base_url, conn.network_mode,
				conn.auth_type, conn.auth_config, conn.credential_id, conn.health_status,
				COALESCE(cred.revoked_at IS NOT NULL, FALSE)
			FROM capabilities c
			JOIN applications a
				ON a.id = c.application_id AND a.workspace_id = c.workspace_id
			LEFT JOIN connections conn
				ON conn.application_id = a.id AND conn.workspace_id = a.workspace_id
			LEFT JOIN credentials cred
				ON cred.id = conn.credential_id AND cred.workspace_id = conn.workspace_id
			WHERE c.workspace_id = $1 AND c.id = $2
		`
		args = []any{req.WorkspaceID, req.CapabilityID}
	} else {
		query = `
			SELECT
				c.id, c.workspace_id, c.application_id, c.version_id, c.name, c.description,
				c.source_protocol, c.execution_mapping, c.input_schema, c.output_schema,
				c.required_permissions, c.risk_level, c.confirmation_required,
				c.timeout_ms, c.rate_limit_rpm, c.enabled, c.status, c.created_at, c.updated_at,
				a.name, a.slug, a.status, a.published_version_id,
				conn.id, conn.protocol, conn.transport, conn.base_url, conn.network_mode,
				conn.auth_type, conn.auth_config, conn.credential_id, conn.health_status,
				COALESCE(cred.revoked_at IS NOT NULL, FALSE)
			FROM applications a
			JOIN capabilities c
				ON c.application_id = a.id AND c.workspace_id = a.workspace_id
			LEFT JOIN connections conn
				ON conn.application_id = a.id AND conn.workspace_id = a.workspace_id
			LEFT JOIN credentials cred
				ON cred.id = conn.credential_id AND cred.workspace_id = conn.workspace_id
			WHERE a.workspace_id = $1 AND a.slug = $2 AND c.name = $3
		`
		args = []any{req.WorkspaceID, req.ApplicationSlug, req.CapabilityName}
	}

	var versionID *string
	err := r.pool.QueryRow(ctx, query, args...).Scan(
		&c.ID, &c.WorkspaceID, &c.ApplicationID, &versionID, &c.Name, &c.Description,
		&c.SourceProtocol, &execMapRaw, &inSchemaRaw, &outSchemaRaw,
		&permsRaw, &c.RiskLevel, &c.ConfirmationRequired,
		&c.TimeoutMs, &c.RateLimitRPM, &c.Enabled, &c.Status, &c.CreatedAt, &c.UpdatedAt,
		&appName, &appSlug, &appStatus, &pubVersionID,
		&connID, &connProto, &connTrans, &connBaseURL, &connNetMode,
		&connAuthType, &connAuthCfg, &connCredID, &connHealth,
		&credRevoked,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ResolvedTarget{}, ErrNotFound
		}
		return ResolvedTarget{}, fmt.Errorf("resolve test capability: %w", err)
	}
	if versionID != nil {
		c.VersionID = *versionID
	}

	if connID == nil || connBaseURL == nil || *connBaseURL == "" {
		return ResolvedTarget{}, ErrConnectionMissing
	}
	if credRevoked {
		return ResolvedTarget{}, ErrCredentialRevoked
	}

	if len(execMapRaw) > 0 {
		if err := json.Unmarshal(execMapRaw, &c.ExecutionMapping); err != nil {
			return ResolvedTarget{}, fmt.Errorf("unmarshal execution_mapping: %w", err)
		}
	}
	if len(inSchemaRaw) > 0 {
		if err := json.Unmarshal(inSchemaRaw, &c.InputSchema); err != nil {
			return ResolvedTarget{}, fmt.Errorf("unmarshal input_schema: %w", err)
		}
	}
	if len(outSchemaRaw) > 0 {
		_ = json.Unmarshal(outSchemaRaw, &c.OutputSchema)
	}
	if len(permsRaw) > 0 {
		_ = json.Unmarshal(permsRaw, &c.RequiredPermissions)
	}
	if c.TimeoutMs <= 0 {
		c.TimeoutMs = capability.DefaultTimeoutMs
	}

	var authCfg map[string]any
	if len(connAuthCfg) > 0 {
		_ = json.Unmarshal(connAuthCfg, &authCfg)
	}

	return ResolvedTarget{
		WorkspaceID:     req.WorkspaceID,
		ApplicationID:   c.ApplicationID,
		ApplicationName: appName,
		ApplicationSlug: appSlug,
		AppStatus:       appStatus,
		VersionID:       pubVersionID,
		Mode:            ModeTest,
		Capability:      c,
		Connection: ResolvedConnection{
			ID:           *connID,
			Protocol:     derefStr(connProto),
			Transport:    derefStr(connTrans),
			BaseURL:      *connBaseURL,
			NetworkMode:  derefStr(connNetMode),
			AuthType:     derefStr(connAuthType),
			AuthConfig:   authCfg,
			CredentialID: connCredID,
			HealthStatus: derefStr(connHealth),
		},
	}, nil
}

func derefStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
