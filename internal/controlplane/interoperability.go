package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"zel/internal/capability"
	"zel/internal/importer/openapi"
	"zel/internal/netguard"
	"zel/internal/vault"

	"github.com/jackc/pgx/v5"
)

// Connection represents an upstream REST/OpenAPI or MCP server endpoint bound to an application.
type Connection struct {
	ID            string         `json:"id"`
	WorkspaceID   string         `json:"workspace_id"`
	ApplicationID string         `json:"application_id"`
	Protocol      string         `json:"protocol"`  // "rest" | "mcp"
	Transport     string         `json:"transport"` // "http" | "streamable_http" | "sse"
	BaseURL       string         `json:"base_url"`
	NetworkMode   string         `json:"network_mode"` // "public" | "private_connector"
	AuthType      string         `json:"auth_type"`    // "none" | "api_key" | "bearer" | "basic" | "oauth2"
	AuthConfig    map[string]any `json:"auth_config,omitempty"`
	CredentialID  *string        `json:"credential_id,omitempty"`
	HealthStatus  string         `json:"health_status"`
	LastError     string         `json:"last_error,omitempty"`
	LastCheckedAt *time.Time     `json:"last_checked_at,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
}

// ConnectionView enriches Connection with non-secret credential metadata when attached.
type ConnectionView struct {
	Connection
	Credential *vault.CredentialSummary `json:"credential,omitempty"`
}

// AuditEvent records security-relevant actions in the Control Plane and Execution Gateway.
type AuditEvent struct {
	ID            string         `json:"id"`
	WorkspaceID   string         `json:"workspace_id"`
	ApplicationID *string        `json:"application_id,omitempty"`
	CapabilityID  *string        `json:"capability_id,omitempty"`
	ActorType     string         `json:"actor_type"` // "developer" | "agent" | "system"
	ActorID       string         `json:"actor_id"`
	Action        string         `json:"action"`
	Decision      string         `json:"decision"` // "allow" | "deny" | "n/a"
	Outcome       string         `json:"outcome"`  // "success" | "failure" | "error"
	Metadata      map[string]any `json:"metadata,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
}

// ConfigureInteroperability attaches the Credential Vault and SSRF network policy to Service.
func (s *Service) ConfigureInteroperability(v *vault.Service, netOpts netguard.Options) {
	s.vault = v
	s.netOpts = netOpts
}

func (s *Service) requireVault() (*vault.Service, error) {
	if s.vault == nil {
		return nil, fmt.Errorf("credential vault is not initialized")
	}
	return s.vault, nil
}

func (s *Service) pgStore() (*PostgresStore, error) {
	pg, ok := s.repo.(*PostgresStore)
	if !ok {
		return nil, fmt.Errorf("interoperability operations require PostgresStore")
	}
	return pg, nil
}

// --- Credentials Management ---

type StoreCredentialRequest struct {
	CredentialType vault.CredentialType `json:"credential_type"`
	Secret         vault.SecretPayload  `json:"secret"`
}

func (s *Service) StoreApplicationCredential(ctx context.Context, workspaceID, developerID, appID string, req StoreCredentialRequest) (vault.CredentialSummary, error) {
	v, err := s.requireVault()
	if err != nil {
		return vault.CredentialSummary{}, err
	}
	pg, err := s.pgStore()
	if err != nil {
		return vault.CredentialSummary{}, err
	}

	if err := verifyAppAccess(ctx, pg.pool, workspaceID, developerID, appID, AppRoleOwner, AppRoleMaintainer); err != nil {
		return vault.CredentialSummary{}, err
	}

	summary, err := v.Store(ctx, vault.StoreCredentialInput{
		WorkspaceID:    workspaceID,
		ApplicationID:  appID,
		CredentialType: req.CredentialType,
		Secret:         req.Secret,
	})
	if err != nil {
		return vault.CredentialSummary{}, err
	}

	_ = pg.RecordAuditEvent(ctx, AuditEvent{
		WorkspaceID:   workspaceID,
		ApplicationID: &appID,
		ActorType:     "developer",
		ActorID:       developerID,
		Action:        "credential.stored",
		Decision:      "allow",
		Outcome:       "success",
		Metadata: map[string]any{
			"credential_id":   summary.ID,
			"vault_ref":       summary.VaultRef,
			"credential_type": summary.CredentialType,
			"key_hint":        summary.KeyHint,
		},
	})

	return summary, nil
}

func (s *Service) ListApplicationCredentials(ctx context.Context, workspaceID, developerID, appID string) ([]vault.CredentialSummary, error) {
	v, err := s.requireVault()
	if err != nil {
		return nil, err
	}
	pg, err := s.pgStore()
	if err != nil {
		return nil, err
	}

	if err := verifyAppAccess(ctx, pg.pool, workspaceID, developerID, appID); err != nil {
		return nil, err
	}
	return v.ListByApplication(ctx, workspaceID, appID)
}

func (s *Service) RotateApplicationCredential(ctx context.Context, workspaceID, developerID, appID, credID string, secret vault.SecretPayload) (vault.CredentialSummary, error) {
	v, err := s.requireVault()
	if err != nil {
		return vault.CredentialSummary{}, err
	}
	pg, err := s.pgStore()
	if err != nil {
		return vault.CredentialSummary{}, err
	}

	if err := verifyAppAccess(ctx, pg.pool, workspaceID, developerID, appID, AppRoleOwner, AppRoleMaintainer); err != nil {
		return vault.CredentialSummary{}, err
	}

	summary, err := v.Rotate(ctx, workspaceID, appID, credID, secret)
	if err != nil {
		return vault.CredentialSummary{}, err
	}

	_ = pg.RecordAuditEvent(ctx, AuditEvent{
		WorkspaceID:   workspaceID,
		ApplicationID: &appID,
		ActorType:     "developer",
		ActorID:       developerID,
		Action:        "credential.rotated",
		Decision:      "allow",
		Outcome:       "success",
		Metadata: map[string]any{
			"credential_id": summary.ID,
			"vault_ref":     summary.VaultRef,
			"key_hint":      summary.KeyHint,
		},
	})

	return summary, nil
}

func (s *Service) RevokeApplicationCredential(ctx context.Context, workspaceID, developerID, appID, credID string) error {
	v, err := s.requireVault()
	if err != nil {
		return err
	}
	pg, err := s.pgStore()
	if err != nil {
		return err
	}

	if err := verifyAppAccess(ctx, pg.pool, workspaceID, developerID, appID, AppRoleOwner, AppRoleMaintainer); err != nil {
		return err
	}

	if err := v.Revoke(ctx, workspaceID, appID, credID); err != nil {
		return err
	}

	_ = pg.RecordAuditEvent(ctx, AuditEvent{
		WorkspaceID:   workspaceID,
		ApplicationID: &appID,
		ActorType:     "developer",
		ActorID:       developerID,
		Action:        "credential.revoked",
		Decision:      "allow",
		Outcome:       "success",
		Metadata: map[string]any{
			"credential_id": credID,
		},
	})

	return nil
}

// --- Connection Configuration ---

type ConfigureConnectionInput struct {
	Protocol     string         `json:"protocol"`  // "rest" (default) | "mcp"
	Transport    string         `json:"transport"` // "http" (default for rest) | "streamable_http" | "sse"
	BaseURL      string         `json:"base_url"`
	AuthType     string         `json:"auth_type"` // "none" | "api_key" | "bearer" | "basic" | "oauth2"
	AuthConfig   map[string]any `json:"auth_config,omitempty"`
	CredentialID string         `json:"credential_id,omitempty"`
}

// UpsertConnectionInput is the direct service convenience form used by internal callers.
type UpsertConnectionInput struct {
	Protocol     string
	Transport    string
	BaseURL      string
	AuthType     string
	AuthConfig   map[string]any
	CredentialID *string
	NetworkMode  string
}

// UpsertConnection configures or replaces an application connection.
func (s *Service) UpsertConnection(ctx context.Context, workspaceID, appID, developerID string, in UpsertConnectionInput) (Connection, error) {
	if s.pool != nil {
		protocol := strings.ToLower(strings.TrimSpace(in.Protocol))
		if protocol == "" {
			protocol = "rest"
		}
		transport := strings.ToLower(strings.TrimSpace(in.Transport))
		if transport == "" {
			transport = "http"
		}
		authType := strings.ToLower(strings.TrimSpace(in.AuthType))
		if authType == "" {
			authType = "none"
		}
		connID, err := NewID("conn")
		if err != nil {
			return Connection{}, err
		}
		authConfig := in.AuthConfig
		if authConfig == nil {
			authConfig = map[string]any{}
		}
		now := time.Now().UTC()
		pg := &PostgresStore{pool: s.pool}
		return pg.UpsertConnection(ctx, workspaceID, developerID, Connection{
			ID:            connID,
			WorkspaceID:   workspaceID,
			ApplicationID: appID,
			Protocol:      protocol,
			Transport:     transport,
			BaseURL:       strings.TrimRight(strings.TrimSpace(in.BaseURL), "/"),
			NetworkMode:   "public",
			AuthType:      authType,
			AuthConfig:    authConfig,
			CredentialID:  in.CredentialID,
			HealthStatus:  "unknown",
			CreatedAt:     now,
			UpdatedAt:     now,
		})
	}
	authConfig := in.AuthConfig
	credentialID := ""
	if in.CredentialID != nil {
		credentialID = *in.CredentialID
	}
	view, err := s.ConfigureConnection(ctx, workspaceID, developerID, appID, ConfigureConnectionInput{
		Protocol:     in.Protocol,
		Transport:    in.Transport,
		BaseURL:      in.BaseURL,
		AuthType:     in.AuthType,
		AuthConfig:   authConfig,
		CredentialID: credentialID,
	})
	if err != nil {
		return Connection{}, err
	}
	return view.Connection, nil
}

func (s *Service) ConfigureConnection(ctx context.Context, workspaceID, developerID, appID string, in ConfigureConnectionInput) (ConnectionView, error) {
	pg, err := s.pgStore()
	if err != nil {
		return ConnectionView{}, err
	}

	protocol := strings.ToLower(strings.TrimSpace(in.Protocol))
	if protocol == "" {
		protocol = "rest"
	}
	if protocol != "rest" && protocol != "mcp" {
		return ConnectionView{}, fmt.Errorf("%w: protocol must be 'rest' or 'mcp'", ErrInvalidInput)
	}

	transport := strings.ToLower(strings.TrimSpace(in.Transport))
	if transport == "" {
		if protocol == "rest" {
			transport = "http"
		} else {
			transport = "streamable_http"
		}
	}
	switch protocol {
	case "rest":
		if transport != "http" {
			return ConnectionView{}, fmt.Errorf("%w: REST connections must use transport 'http'", ErrInvalidInput)
		}
	case "mcp":
		if transport != "streamable_http" && transport != "sse" {
			return ConnectionView{}, fmt.Errorf("%w: MCP connections must use transport 'streamable_http' or 'sse'", ErrInvalidInput)
		}
	}

	validatedURL, err := netguard.ValidateOutboundURL(ctx, in.BaseURL, s.netOpts)
	if err != nil {
		return ConnectionView{}, err
	}
	cleanBaseURL := strings.TrimRight(validatedURL.String(), "/")

	authType := strings.ToLower(strings.TrimSpace(in.AuthType))
	if authType == "" {
		authType = "none"
	}
	switch authType {
	case "none", "api_key", "bearer", "basic", "oauth2":
	default:
		return ConnectionView{}, fmt.Errorf("%w: unsupported auth_type %q", ErrInvalidInput, authType)
	}

	var credPtr *string
	var credSummary *vault.CredentialSummary
	credID := strings.TrimSpace(in.CredentialID)
	if authType == "none" && credID != "" {
		return ConnectionView{}, fmt.Errorf("%w: credential_id cannot be set when auth_type is 'none'", ErrInvalidInput)
	}
	if authType != "none" {
		if credID == "" {
			return ConnectionView{}, fmt.Errorf("%w: credential_id is required when auth_type is %q", ErrInvalidInput, authType)
		}
		v, err := s.requireVault()
		if err != nil {
			return ConnectionView{}, err
		}
		meta, err := v.GetMetadata(ctx, workspaceID, appID, credID)
		if err != nil {
			return ConnectionView{}, err
		}
		if meta.Revoked {
			return ConnectionView{}, vault.ErrCredentialRevoked
		}
		if string(meta.CredentialType) != authType {
			return ConnectionView{}, fmt.Errorf("%w: credential type %q does not match connection auth_type %q", ErrInvalidInput, meta.CredentialType, authType)
		}
		credPtr = &credID
		credSummary = &meta
	}

	connID, err := NewID("conn")
	if err != nil {
		return ConnectionView{}, err
	}

	authCfg := in.AuthConfig
	if authCfg == nil {
		authCfg = map[string]any{}
	}

	now := time.Now().UTC()
	conn := Connection{
		ID:            connID,
		WorkspaceID:   workspaceID,
		ApplicationID: appID,
		Protocol:      protocol,
		Transport:     transport,
		BaseURL:       cleanBaseURL,
		NetworkMode:   "public",
		AuthType:      authType,
		AuthConfig:    authCfg,
		CredentialID:  credPtr,
		HealthStatus:  "unknown",
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	var oldConn Connection
	if existing, err := pg.GetConnection(ctx, workspaceID, developerID, appID); err == nil {
		oldConn = existing
	}
	saved, err := pg.UpsertConnection(ctx, workspaceID, developerID, conn)
	if err != nil {
		return ConnectionView{}, err
	}
	if s.vault != nil {
		oldCredential := ""
		if oldConn.CredentialID != nil {
			oldCredential = *oldConn.CredentialID
		}
		newCredential := ""
		if saved.CredentialID != nil {
			newCredential = *saved.CredentialID
		}
		if oldCredential != newCredential || oldConn.AuthType != saved.AuthType {
			s.vault.InvalidateApplication(workspaceID, appID)
		}
	}

	_ = pg.RecordAuditEvent(ctx, AuditEvent{
		WorkspaceID:   workspaceID,
		ApplicationID: &appID,
		ActorType:     "developer",
		ActorID:       developerID,
		Action:        "connection.configured",
		Decision:      "allow",
		Outcome:       "success",
		Metadata: map[string]any{
			"connection_id": saved.ID,
			"protocol":      saved.Protocol,
			"transport":     saved.Transport,
			"base_url":      saved.BaseURL,
			"auth_type":     saved.AuthType,
		},
	})

	return ConnectionView{
		Connection: saved,
		Credential: credSummary,
	}, nil
}

func (s *Service) GetConnection(ctx context.Context, workspaceID, developerID, appID string) (ConnectionView, error) {
	pg, err := s.pgStore()
	if err != nil {
		return ConnectionView{}, err
	}

	conn, err := pg.GetConnection(ctx, workspaceID, developerID, appID)
	if err != nil {
		return ConnectionView{}, err
	}

	view := ConnectionView{Connection: conn}
	if conn.CredentialID != nil && *conn.CredentialID != "" && s.vault != nil {
		if meta, err := s.vault.GetMetadata(ctx, workspaceID, appID, *conn.CredentialID); err == nil {
			view.Credential = &meta
		}
	}
	return view, nil
}

// --- OpenAPI 3.x Ingestion & Capability Listing ---

type ImportOpenAPIURLRequest struct {
	SpecURL string `json:"spec_url"`
}

type ImportOpenAPIResponse struct {
	ApplicationID    string                           `json:"application_id"`
	Title            string                           `json:"title"`
	Version          string                           `json:"version"`
	OpenAPIVersion   string                           `json:"openapi_version"`
	SuggestedBaseURL string                           `json:"suggested_base_url,omitempty"`
	Servers          []string                         `json:"servers,omitempty"`
	SecuritySchemes  []openapi.SecuritySchemeInfo     `json:"security_schemes,omitempty"`
	ImportedCount    int                              `json:"imported_count"`
	Capabilities     []capability.CanonicalCapability `json:"capabilities"`
	Warnings         []string                         `json:"warnings,omitempty"`
}

func (s *Service) ImportOpenAPI(ctx context.Context, workspaceID, developerID, appID string, rawBody []byte) (ImportOpenAPIResponse, error) {
	pg, err := s.pgStore()
	if err != nil {
		return ImportOpenAPIResponse{}, err
	}

	if err := verifyAppAccess(ctx, pg.pool, workspaceID, developerID, appID, AppRoleOwner, AppRoleMaintainer); err != nil {
		return ImportOpenAPIResponse{}, err
	}

	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 {
		return ImportOpenAPIResponse{}, fmt.Errorf("%w: request body cannot be empty", ErrInvalidInput)
	}

	parseOpts := openapi.ParseOptions{
		WorkspaceID:   workspaceID,
		ApplicationID: appID,
		Now:           time.Now().UTC(),
	}

	var parsed openapi.ParseResult

	// Check if JSON envelope contains {"spec_url": "..."} rather than a direct OpenAPI document.
	var urlReq ImportOpenAPIURLRequest
	if strings.HasPrefix(string(trimmed), "{") && json.Unmarshal(trimmed, &urlReq) == nil && strings.TrimSpace(urlReq.SpecURL) != "" {
		parsed, err = openapi.FetchAndParseURL(ctx, urlReq.SpecURL, s.netOpts, parseOpts)
	} else {
		parsed, err = openapi.ParseDocument(trimmed, parseOpts)
	}
	if err != nil {
		return ImportOpenAPIResponse{}, err
	}

	storedCaps, err := pg.UpsertImportedCapabilities(ctx, workspaceID, developerID, appID, parsed.Capabilities)
	if err != nil {
		return ImportOpenAPIResponse{}, err
	}

	_ = pg.RecordAuditEvent(ctx, AuditEvent{
		WorkspaceID:   workspaceID,
		ApplicationID: &appID,
		ActorType:     "developer",
		ActorID:       developerID,
		Action:        "openapi.imported",
		Decision:      "allow",
		Outcome:       "success",
		Metadata: map[string]any{
			"spec_title":      parsed.Title,
			"openapi_version": parsed.OpenAPIVersion,
			"imported_count":  len(storedCaps),
		},
	})

	return ImportOpenAPIResponse{
		ApplicationID:    appID,
		Title:            parsed.Title,
		Version:          parsed.Version,
		OpenAPIVersion:   parsed.OpenAPIVersion,
		SuggestedBaseURL: parsed.BaseURL,
		Servers:          parsed.Servers,
		SecuritySchemes:  parsed.SecuritySchemes,
		ImportedCount:    len(storedCaps),
		Capabilities:     storedCaps,
		Warnings:         parsed.Warnings,
	}, nil
}

func (s *Service) ListApplicationCapabilities(ctx context.Context, workspaceID, developerID, appID string) ([]capability.CanonicalCapability, error) {
	pg, err := s.pgStore()
	if err != nil {
		return nil, err
	}
	return pg.ListCapabilitiesByApplication(ctx, workspaceID, developerID, appID)
}

// --- PostgreSQL Persistence Helpers ---

func (s *PostgresStore) UpsertConnection(ctx context.Context, workspaceID, developerID string, conn Connection) (Connection, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Connection{}, fmt.Errorf("begin upsert connection tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	app, err := lockAppForMutation(ctx, tx, workspaceID, developerID, conn.ApplicationID, AppRoleOwner, AppRoleMaintainer)
	if err != nil {
		return Connection{}, err
	}

	authCfgBytes, err := json.Marshal(conn.AuthConfig)
	if err != nil {
		return Connection{}, fmt.Errorf("%w: marshal auth_config: %v", ErrInvalidInput, err)
	}

	var saved Connection
	var savedAuthCfg []byte
	err = tx.QueryRow(ctx, `
		INSERT INTO connections (
			id, workspace_id, application_id, protocol, transport, base_url,
			network_mode, auth_type, auth_config, credential_id, health_status,
			created_at, updated_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		ON CONFLICT (application_id) DO UPDATE SET
			protocol      = EXCLUDED.protocol,
			transport     = EXCLUDED.transport,
			base_url      = EXCLUDED.base_url,
			network_mode  = EXCLUDED.network_mode,
			auth_type     = EXCLUDED.auth_type,
			auth_config   = EXCLUDED.auth_config,
			credential_id = EXCLUDED.credential_id,
			health_status = 'unknown',
			last_error    = '',
			updated_at    = EXCLUDED.updated_at
		RETURNING id, workspace_id, application_id, protocol, transport, base_url,
		          network_mode, auth_type, auth_config, credential_id, health_status,
		          last_error, last_checked_at, created_at, updated_at
	`,
		conn.ID, conn.WorkspaceID, conn.ApplicationID, conn.Protocol, conn.Transport, conn.BaseURL,
		conn.NetworkMode, conn.AuthType, authCfgBytes, conn.CredentialID, conn.HealthStatus,
		conn.CreatedAt, conn.UpdatedAt,
	).Scan(
		&saved.ID, &saved.WorkspaceID, &saved.ApplicationID, &saved.Protocol, &saved.Transport, &saved.BaseURL,
		&saved.NetworkMode, &saved.AuthType, &savedAuthCfg, &saved.CredentialID, &saved.HealthStatus,
		&saved.LastError, &saved.LastCheckedAt, &saved.CreatedAt, &saved.UpdatedAt,
	)
	if err != nil {
		return Connection{}, mapDBError(err)
	}

	saved.AuthConfig = map[string]any{}
	if len(savedAuthCfg) > 0 {
		_ = json.Unmarshal(savedAuthCfg, &saved.AuthConfig)
	}

	// Automatically advance application from 'draft' -> 'configured' once a connection is attached.
	if app.Status == AppStatusDraft {
		_, err = tx.Exec(ctx, `
			UPDATE applications SET status = 'configured', updated_at = $1
			WHERE id = $2 AND workspace_id = $3
		`, conn.UpdatedAt, app.ID, workspaceID)
		if err != nil {
			return Connection{}, mapDBError(err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return Connection{}, fmt.Errorf("commit upsert connection tx: %w", err)
	}
	return saved, nil
}

func (s *PostgresStore) GetConnection(ctx context.Context, workspaceID, developerID, appID string) (Connection, error) {
	if err := verifyAppAccess(ctx, s.pool, workspaceID, developerID, appID); err != nil {
		return Connection{}, err
	}

	var conn Connection
	var authCfgBytes []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id, workspace_id, application_id, protocol, transport, base_url,
		       network_mode, auth_type, auth_config, credential_id, health_status,
		       last_error, last_checked_at, created_at, updated_at
		FROM connections
		WHERE workspace_id = $1 AND application_id = $2
	`, workspaceID, appID).Scan(
		&conn.ID, &conn.WorkspaceID, &conn.ApplicationID, &conn.Protocol, &conn.Transport, &conn.BaseURL,
		&conn.NetworkMode, &conn.AuthType, &authCfgBytes, &conn.CredentialID, &conn.HealthStatus,
		&conn.LastError, &conn.LastCheckedAt, &conn.CreatedAt, &conn.UpdatedAt,
	)
	if err != nil {
		return Connection{}, mapDBError(err)
	}
	conn.AuthConfig = map[string]any{}
	if len(authCfgBytes) > 0 {
		_ = json.Unmarshal(authCfgBytes, &conn.AuthConfig)
	}
	return conn, nil
}

func (s *PostgresStore) UpsertImportedCapabilities(ctx context.Context, workspaceID, developerID, appID string, caps []capability.CanonicalCapability) ([]capability.CanonicalCapability, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin upsert capabilities tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := lockAppForMutation(ctx, tx, workspaceID, developerID, appID, AppRoleOwner, AppRoleMaintainer); err != nil {
		return nil, err
	}

	savedList := make([]capability.CanonicalCapability, 0, len(caps))
	for _, c := range caps {
		mapBytes, err := json.Marshal(c.ExecutionMapping)
		if err != nil {
			return nil, fmt.Errorf("%w: marshal execution_mapping: %v", ErrInvalidInput, err)
		}
		inBytes, err := json.Marshal(c.InputSchema)
		if err != nil {
			return nil, fmt.Errorf("%w: marshal input_schema: %v", ErrInvalidInput, err)
		}
		outSchema := c.OutputSchema
		if outSchema == nil {
			outSchema = map[string]any{}
		}
		outBytes, err := json.Marshal(outSchema)
		if err != nil {
			return nil, fmt.Errorf("%w: marshal output_schema: %v", ErrInvalidInput, err)
		}
		perms := c.RequiredPermissions
		if perms == nil {
			perms = []string{}
		}
		permBytes, err := json.Marshal(perms)
		if err != nil {
			return nil, fmt.Errorf("%w: marshal required_permissions: %v", ErrInvalidInput, err)
		}

		// Re-importing updates definitions safely while forcing enabled=false & status='draft' until reviewed.
		var row capability.CanonicalCapability
		var protoStr, riskStr, statusStr string
		var rawMap, rawIn, rawOut, rawPerms []byte
		err = tx.QueryRow(ctx, `
			INSERT INTO capabilities (
				id, workspace_id, application_id, name, description, source_protocol,
				execution_mapping, input_schema, output_schema, required_permissions,
				risk_level, confirmation_required, enabled, status, created_at, updated_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, FALSE, 'draft', $13, $14)
			ON CONFLICT (application_id, name) DO UPDATE SET
				description           = EXCLUDED.description,
				source_protocol       = EXCLUDED.source_protocol,
				execution_mapping     = EXCLUDED.execution_mapping,
				input_schema          = EXCLUDED.input_schema,
				output_schema         = EXCLUDED.output_schema,
				required_permissions  = EXCLUDED.required_permissions,
				risk_level            = EXCLUDED.risk_level,
				confirmation_required = EXCLUDED.confirmation_required,
				enabled               = FALSE,
				status                = 'draft',
				updated_at            = EXCLUDED.updated_at
			RETURNING id, workspace_id, application_id, COALESCE(version_id, ''), name, description,
			          source_protocol, execution_mapping, input_schema, output_schema,
			          required_permissions, risk_level, confirmation_required, timeout_ms, rate_limit_rpm, enabled, status,
			          created_at, updated_at
		`,
			c.ID, workspaceID, appID, c.Name, c.Description, string(c.SourceProtocol),
			mapBytes, inBytes, outBytes, permBytes,
			string(c.RiskLevel), c.ConfirmationRequired, c.CreatedAt, c.UpdatedAt,
		).Scan(
			&row.ID, &row.WorkspaceID, &row.ApplicationID, &row.VersionID, &row.Name, &row.Description,
			&protoStr, &rawMap, &rawIn, &rawOut,
			&rawPerms, &riskStr, &row.ConfirmationRequired, &row.TimeoutMs, &row.RateLimitRPM, &row.Enabled, &statusStr,
			&row.CreatedAt, &row.UpdatedAt,
		)
		if err != nil {
			return nil, mapDBError(err)
		}

		row.SourceProtocol = capability.SourceProtocol(protoStr)
		row.RiskLevel = capability.RiskLevel(riskStr)
		row.Status = capability.CapabilityStatus(statusStr)
		_ = json.Unmarshal(rawMap, &row.ExecutionMapping)
		_ = json.Unmarshal(rawIn, &row.InputSchema)
		_ = json.Unmarshal(rawOut, &row.OutputSchema)
		_ = json.Unmarshal(rawPerms, &row.RequiredPermissions)

		savedList = append(savedList, row)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit upsert capabilities tx: %w", err)
	}
	return savedList, nil
}

func (s *PostgresStore) ListCapabilitiesByApplication(ctx context.Context, workspaceID, developerID, appID string) ([]capability.CanonicalCapability, error) {
	if err := verifyAppAccess(ctx, s.pool, workspaceID, developerID, appID); err != nil {
		return nil, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, workspace_id, application_id, COALESCE(version_id, ''), name, description,
		       source_protocol, execution_mapping, input_schema, output_schema,
		       required_permissions, risk_level, confirmation_required, timeout_ms, rate_limit_rpm, enabled, status,
		       created_at, updated_at
		FROM capabilities
		WHERE workspace_id = $1 AND application_id = $2
		ORDER BY name ASC
	`, workspaceID, appID)
	if err != nil {
		return nil, mapDBError(err)
	}
	defer rows.Close()

	out := make([]capability.CanonicalCapability, 0)
	for rows.Next() {
		var row capability.CanonicalCapability
		var protoStr, riskStr, statusStr string
		var rawMap, rawIn, rawOut, rawPerms []byte
		if err := rows.Scan(
			&row.ID, &row.WorkspaceID, &row.ApplicationID, &row.VersionID, &row.Name, &row.Description,
			&protoStr, &rawMap, &rawIn, &rawOut,
			&rawPerms, &riskStr, &row.ConfirmationRequired, &row.TimeoutMs, &row.RateLimitRPM, &row.Enabled, &statusStr,
			&row.CreatedAt, &row.UpdatedAt,
		); err != nil {
			return nil, mapDBError(err)
		}
		row.SourceProtocol = capability.SourceProtocol(protoStr)
		row.RiskLevel = capability.RiskLevel(riskStr)
		row.Status = capability.CapabilityStatus(statusStr)
		_ = json.Unmarshal(rawMap, &row.ExecutionMapping)
		_ = json.Unmarshal(rawIn, &row.InputSchema)
		_ = json.Unmarshal(rawOut, &row.OutputSchema)
		_ = json.Unmarshal(rawPerms, &row.RequiredPermissions)
		out = append(out, row)
	}
	return out, mapDBError(rows.Err())
}

func (s *PostgresStore) RecordAuditEvent(ctx context.Context, ev AuditEvent) error {
	if ev.ID == "" {
		id, err := NewID("aud")
		if err != nil {
			return err
		}
		ev.ID = id
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	if ev.Decision == "" {
		ev.Decision = "allow"
	}
	if ev.Outcome == "" {
		ev.Outcome = "success"
	}
	meta := ev.Metadata
	if meta == nil {
		meta = map[string]any{}
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return err
	}

	_, err = s.pool.Exec(ctx, `
		INSERT INTO audit_events (
			id, workspace_id, application_id, capability_id, actor_type, actor_id,
			action, decision, outcome, metadata, created_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`,
		ev.ID, ev.WorkspaceID, ev.ApplicationID, ev.CapabilityID, ev.ActorType, ev.ActorID,
		ev.Action, ev.Decision, ev.Outcome, metaBytes, ev.CreatedAt,
	)
	return err
}

// Helper to ensure errors.Is checks work cleanly across packages
var _ = pgx.ErrNoRows
var _ = errors.Is
