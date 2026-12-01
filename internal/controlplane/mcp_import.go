package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"zel/internal/capability"
	"zel/internal/importer/mcp"
	"zel/internal/netguard"
	"zel/internal/vault"
)

// ImportMCPRequest configures upstream MCP server registration and live tool discovery.
type ImportMCPRequest struct {
	ServerURL    string         `json:"server_url,omitempty"`
	Transport    string         `json:"transport,omitempty"`     // "streamable_http" | "sse"
	AuthType     string         `json:"auth_type,omitempty"`     // optional: "none" | "api_key" | "bearer" | "basic" | "oauth2"
	CredentialID string         `json:"credential_id,omitempty"` // optional vault credential ID
	AuthConfig   map[string]any `json:"auth_config,omitempty"`
}

// ImportMCPResponse summarizes the MCP handshake, updated connection, and imported draft capabilities.
type ImportMCPResponse struct {
	ApplicationID   string                           `json:"application_id"`
	Connection      ConnectionView                   `json:"connection"`
	ServerInfo      mcp.ServerInfo                   `json:"server_info"`
	ProtocolVersion string                           `json:"protocol_version,omitempty"`
	Transport       string                           `json:"transport"`
	SessionID       string                           `json:"session_id,omitempty"`
	LatencyMs       int64                            `json:"latency_ms"`
	ImportedCount   int                              `json:"imported_count"`
	Capabilities    []capability.CanonicalCapability `json:"capabilities"`
	Warnings        []string                         `json:"warnings,omitempty"`
}

// ConnectionCheckResult reports live upstream connectivity and secret-free diagnostics.
type ConnectionCheckResult struct {
	ApplicationID        string          `json:"application_id"`
	ConnectionID         string          `json:"connection_id"`
	Protocol             string          `json:"protocol"`
	Transport            string          `json:"transport"`
	BaseURL              string          `json:"base_url"`
	Healthy              bool            `json:"healthy"`
	HealthStatus         string          `json:"health_status"` // "healthy" | "unhealthy"
	LatencyMs            int64           `json:"latency_ms"`
	CheckedAt            time.Time       `json:"checked_at"`
	ServerInfo           *mcp.ServerInfo `json:"server_info,omitempty"`
	ProtocolVersion      string          `json:"protocol_version,omitempty"`
	DiscoveredToolsCount *int            `json:"discovered_tools_count,omitempty"`
	HTTPStatus           int             `json:"http_status,omitempty"`
	Error                string          `json:"error,omitempty"`
	Hint                 string          `json:"hint,omitempty"`
}

// ImportMCP registers or updates an upstream MCP server, executes initialize -> tools/list
// with in-memory vault credential decryption, and persists discovered tools as disabled drafts.
func (s *Service) ImportMCP(ctx context.Context, workspaceID, developerID, appID string, req ImportMCPRequest) (ImportMCPResponse, error) {
	pg, err := s.pgStore()
	if err != nil {
		return ImportMCPResponse{}, err
	}

	if err := verifyAppAccess(ctx, pg.pool, workspaceID, developerID, appID, AppRoleOwner, AppRoleMaintainer); err != nil {
		return ImportMCPResponse{}, err
	}

	existingConn, existingErr := pg.GetConnection(ctx, workspaceID, developerID, appID)
	hasExisting := existingErr == nil
	if existingErr != nil && !errors.Is(existingErr, ErrNotFound) {
		return ImportMCPResponse{}, existingErr
	}

	rawServerURL := strings.TrimSpace(req.ServerURL)
	if rawServerURL == "" {
		if hasExisting && existingConn.Protocol == "mcp" {
			rawServerURL = existingConn.BaseURL
		} else {
			return ImportMCPResponse{}, fmt.Errorf("%w: server_url is required when no MCP connection is configured", ErrInvalidInput)
		}
	}

	validatedURL, err := netguard.ValidateOutboundURL(ctx, rawServerURL, s.netOpts)
	if err != nil {
		return ImportMCPResponse{}, err
	}
	cleanBaseURL := strings.TrimRight(validatedURL.String(), "/")

	rawTransport := strings.TrimSpace(req.Transport)
	if rawTransport == "" && hasExisting && existingConn.Protocol == "mcp" && existingConn.Transport != "" {
		rawTransport = existingConn.Transport
	}
	transport, err := mcp.NormalizeTransport(rawTransport)
	if err != nil {
		return ImportMCPResponse{}, err
	}

	// Resolve auth_type and credential_id (explicit request fields override existing connection settings).
	authType := strings.ToLower(strings.TrimSpace(req.AuthType))
	credID := strings.TrimSpace(req.CredentialID)
	if authType == "" && credID == "" && hasExisting {
		authType = existingConn.AuthType
		if existingConn.CredentialID != nil {
			credID = *existingConn.CredentialID
		}
	}
	if authType == "" {
		if credID != "" {
			return ImportMCPResponse{}, fmt.Errorf("%w: auth_type is required when credential_id is specified", ErrInvalidInput)
		}
		authType = "none"
	}

	var (
		credPtr      *string
		credSummary  *vault.CredentialSummary
		decryptedPtr *vault.DecryptedCredential
	)

	switch authType {
	case "none":
		if credID != "" {
			return ImportMCPResponse{}, fmt.Errorf("%w: credential_id cannot be set when auth_type is 'none'", ErrInvalidInput)
		}
	case "api_key", "bearer", "basic", "oauth2":
		if credID == "" {
			return ImportMCPResponse{}, fmt.Errorf("%w: credential_id is required when auth_type is %q", ErrInvalidInput, authType)
		}
		v, err := s.requireVault()
		if err != nil {
			return ImportMCPResponse{}, err
		}
		meta, err := v.GetMetadata(ctx, workspaceID, appID, credID)
		if err != nil {
			return ImportMCPResponse{}, err
		}
		if meta.Revoked {
			return ImportMCPResponse{}, vault.ErrCredentialRevoked
		}
		if string(meta.CredentialType) != authType {
			return ImportMCPResponse{}, fmt.Errorf("%w: credential type %q does not match auth_type %q", ErrInvalidInput, meta.CredentialType, authType)
		}
		decrypted, err := v.ResolveForExecution(ctx, workspaceID, meta.VaultRef)
		if err != nil {
			return ImportMCPResponse{}, err
		}
		credPtr = &credID
		credSummary = &meta
		decryptedPtr = &decrypted
	default:
		return ImportMCPResponse{}, fmt.Errorf("%w: unsupported auth_type %q", ErrInvalidInput, authType)
	}

	now := time.Now().UTC()
	discRes, err := mcp.Discover(ctx, mcp.DiscoveryOptions{
		WorkspaceID:   workspaceID,
		ApplicationID: appID,
		ServerURL:     cleanBaseURL,
		Transport:     transport,
		Credential:    decryptedPtr,
		NetOptions:    s.netOpts,
		Timeout:       15 * time.Second,
		Now:           now,
	})
	if err != nil {
		safeMsg := mcp.SanitizeError(err, decryptedPtr)
		if hasExisting {
			_ = pg.UpdateConnectionHealth(ctx, workspaceID, appID, "unhealthy", safeMsg, now)
		}
		_ = pg.RecordAuditEvent(ctx, AuditEvent{
			WorkspaceID:   workspaceID,
			ApplicationID: &appID,
			ActorType:     "developer",
			ActorID:       developerID,
			Action:        "mcp.import_failed",
			Decision:      "allow",
			Outcome:       "failure",
			Metadata: map[string]any{
				"server_url": cleanBaseURL,
				"transport":  string(transport),
				"error":      safeMsg,
			},
		})
		return ImportMCPResponse{}, fmt.Errorf("%w: %s", wrapUpstreamMCPError(err), safeMsg)
	}

	connID, err := NewID("conn")
	if err != nil {
		return ImportMCPResponse{}, err
	}
	authCfg := req.AuthConfig
	if authCfg == nil {
		if hasExisting && existingConn.AuthConfig != nil {
			authCfg = existingConn.AuthConfig
		} else {
			authCfg = map[string]any{}
		}
	}

	savedConn, err := pg.UpsertConnection(ctx, workspaceID, developerID, Connection{
		ID:            connID,
		WorkspaceID:   workspaceID,
		ApplicationID: appID,
		Protocol:      "mcp",
		Transport:     string(discRes.Transport),
		BaseURL:       cleanBaseURL,
		NetworkMode:   "public",
		AuthType:      authType,
		AuthConfig:    authCfg,
		CredentialID:  credPtr,
		HealthStatus:  "healthy",
		LastError:     "",
		LastCheckedAt: &now,
		CreatedAt:     now,
		UpdatedAt:     now,
	})
	if err != nil {
		return ImportMCPResponse{}, err
	}
	_ = pg.UpdateConnectionHealth(ctx, workspaceID, appID, "healthy", "", now)
	savedConn.HealthStatus = "healthy"
	savedConn.LastCheckedAt = &now

	storedCaps, err := pg.UpsertImportedCapabilities(ctx, workspaceID, developerID, appID, discRes.Capabilities)
	if err != nil {
		return ImportMCPResponse{}, err
	}

	_ = pg.RecordAuditEvent(ctx, AuditEvent{
		WorkspaceID:   workspaceID,
		ApplicationID: &appID,
		ActorType:     "developer",
		ActorID:       developerID,
		Action:        "mcp.imported",
		Decision:      "allow",
		Outcome:       "success",
		Metadata: map[string]any{
			"server_url":       cleanBaseURL,
			"transport":        string(discRes.Transport),
			"server_name":      discRes.ServerInfo.Name,
			"protocol_version": discRes.ProtocolVersion,
			"imported_count":   len(storedCaps),
			"latency_ms":       discRes.LatencyMs,
		},
	})

	return ImportMCPResponse{
		ApplicationID: appID,
		Connection: ConnectionView{
			Connection: savedConn,
			Credential: credSummary,
		},
		ServerInfo:      discRes.ServerInfo,
		ProtocolVersion: discRes.ProtocolVersion,
		Transport:       string(discRes.Transport),
		SessionID:       discRes.SessionID,
		LatencyMs:       discRes.LatencyMs,
		ImportedCount:   len(storedCaps),
		Capabilities:    storedCaps,
		Warnings:        discRes.Warnings,
	}, nil
}

// CheckConnection re-verifies upstream MCP or REST connectivity, persists health status,
// and returns actionable, secret-free diagnostics.
func (s *Service) CheckConnection(ctx context.Context, workspaceID, developerID, appID string) (ConnectionCheckResult, error) {
	pg, err := s.pgStore()
	if err != nil {
		return ConnectionCheckResult{}, err
	}

	conn, err := pg.GetConnection(ctx, workspaceID, developerID, appID)
	if err != nil {
		return ConnectionCheckResult{}, err
	}

	now := time.Now().UTC()
	var decryptedPtr *vault.DecryptedCredential

	if conn.CredentialID != nil && *conn.CredentialID != "" {
		v, err := s.requireVault()
		if err != nil {
			return ConnectionCheckResult{}, err
		}
		meta, err := v.GetMetadata(ctx, workspaceID, appID, *conn.CredentialID)
		if err != nil {
			msg := "attached vault credential could not be found"
			_ = pg.UpdateConnectionHealth(ctx, workspaceID, appID, "unhealthy", msg, now)
			return ConnectionCheckResult{
				ApplicationID: appID,
				ConnectionID:  conn.ID,
				Protocol:      conn.Protocol,
				Transport:     conn.Transport,
				BaseURL:       conn.BaseURL,
				Healthy:       false,
				HealthStatus:  "unhealthy",
				CheckedAt:     now,
				Error:         msg,
				Hint:          "Store a new secret with `zel secret set` and attach it via `zel connection set`.",
			}, nil
		}
		if meta.Revoked {
			msg := "attached vault credential has been revoked"
			_ = pg.UpdateConnectionHealth(ctx, workspaceID, appID, "unhealthy", msg, now)
			return ConnectionCheckResult{
				ApplicationID: appID,
				ConnectionID:  conn.ID,
				Protocol:      conn.Protocol,
				Transport:     conn.Transport,
				BaseURL:       conn.BaseURL,
				Healthy:       false,
				HealthStatus:  "unhealthy",
				CheckedAt:     now,
				Error:         msg,
				Hint:          "Rotate or replace the revoked credential in the Credential Vault and update the connection.",
			}, nil
		}
		decrypted, err := v.ResolveForExecution(ctx, workspaceID, meta.VaultRef)
		if err != nil {
			return ConnectionCheckResult{}, err
		}
		decryptedPtr = &decrypted
	}

	var result ConnectionCheckResult
	if conn.Protocol == "mcp" {
		result = s.checkMCPConnection(ctx, conn, decryptedPtr, now)
	} else {
		result = s.checkRESTConnection(ctx, conn, decryptedPtr, now)
	}

	if err := pg.UpdateConnectionHealth(ctx, workspaceID, appID, result.HealthStatus, result.Error, now); err != nil {
		return ConnectionCheckResult{}, fmt.Errorf("persist connection health: %w", err)
	}

	outcome := "success"
	if !result.Healthy {
		outcome = "failure"
	}
	_ = pg.RecordAuditEvent(ctx, AuditEvent{
		WorkspaceID:   workspaceID,
		ApplicationID: &appID,
		ActorType:     "developer",
		ActorID:       developerID,
		Action:        "connection.checked",
		Decision:      "allow",
		Outcome:       outcome,
		Metadata: map[string]any{
			"connection_id": conn.ID,
			"protocol":      conn.Protocol,
			"transport":     conn.Transport,
			"healthy":       result.Healthy,
			"latency_ms":    result.LatencyMs,
			"error":         result.Error,
		},
	})

	return result, nil
}

func (s *Service) checkMCPConnection(ctx context.Context, conn Connection, cred *vault.DecryptedCredential, now time.Time) ConnectionCheckResult {
	transport, err := mcp.NormalizeTransport(conn.Transport)
	if err != nil {
		return ConnectionCheckResult{
			ApplicationID: conn.ApplicationID,
			ConnectionID:  conn.ID,
			Protocol:      conn.Protocol,
			Transport:     conn.Transport,
			BaseURL:       conn.BaseURL,
			Healthy:       false,
			HealthStatus:  "unhealthy",
			CheckedAt:     now,
			Error:         err.Error(),
			Hint:          "Configure transport as 'streamable_http' or 'sse'.",
		}
	}

	discRes, err := mcp.Discover(ctx, mcp.DiscoveryOptions{
		WorkspaceID:   conn.WorkspaceID,
		ApplicationID: conn.ApplicationID,
		ServerURL:     conn.BaseURL,
		Transport:     transport,
		Credential:    cred,
		NetOptions:    s.netOpts,
		Timeout:       12 * time.Second,
		Now:           now,
	})
	if err != nil {
		safeErr := mcp.SanitizeError(err, cred)
		return ConnectionCheckResult{
			ApplicationID: conn.ApplicationID,
			ConnectionID:  conn.ID,
			Protocol:      conn.Protocol,
			Transport:     string(transport),
			BaseURL:       conn.BaseURL,
			Healthy:       false,
			HealthStatus:  "unhealthy",
			CheckedAt:     now,
			Error:         safeErr,
			Hint:          buildMCPDiagnosticHint(safeErr, transport),
		}
	}

	toolCount := len(discRes.Tools)
	srvInfo := discRes.ServerInfo
	return ConnectionCheckResult{
		ApplicationID:        conn.ApplicationID,
		ConnectionID:         conn.ID,
		Protocol:             conn.Protocol,
		Transport:            string(discRes.Transport),
		BaseURL:              conn.BaseURL,
		Healthy:              true,
		HealthStatus:         "healthy",
		LatencyMs:            discRes.LatencyMs,
		CheckedAt:            now,
		ServerInfo:           &srvInfo,
		ProtocolVersion:      discRes.ProtocolVersion,
		DiscoveredToolsCount: &toolCount,
	}
}

func (s *Service) checkRESTConnection(ctx context.Context, conn Connection, cred *vault.DecryptedCredential, now time.Time) ConnectionCheckResult {
	start := time.Now()
	validatedURL, err := netguard.ValidateOutboundURL(ctx, conn.BaseURL, s.netOpts)
	if err != nil {
		return ConnectionCheckResult{
			ApplicationID: conn.ApplicationID,
			ConnectionID:  conn.ID,
			Protocol:      conn.Protocol,
			Transport:     conn.Transport,
			BaseURL:       conn.BaseURL,
			Healthy:       false,
			HealthStatus:  "unhealthy",
			LatencyMs:     time.Since(start).Milliseconds(),
			CheckedAt:     now,
			Error:         err.Error(),
			Hint:          "Ensure base_url uses HTTPS and resolves to a public, non-reserved IP address.",
		}
	}

	client := netguard.NewSafeHTTPClient(s.netOpts, 10*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, validatedURL.String(), nil)
	if err != nil {
		return ConnectionCheckResult{
			ApplicationID: conn.ApplicationID,
			ConnectionID:  conn.ID,
			Protocol:      conn.Protocol,
			Transport:     conn.Transport,
			BaseURL:       conn.BaseURL,
			Healthy:       false,
			HealthStatus:  "unhealthy",
			LatencyMs:     time.Since(start).Milliseconds(),
			CheckedAt:     now,
			Error:         err.Error(),
		}
	}
	if err := injectRESTCredential(req, cred); err != nil {
		safeErr := mcp.SanitizeError(err, cred)
		return ConnectionCheckResult{
			ApplicationID: conn.ApplicationID,
			ConnectionID:  conn.ID,
			Protocol:      conn.Protocol,
			Transport:     conn.Transport,
			BaseURL:       conn.BaseURL,
			Healthy:       false,
			HealthStatus:  "unhealthy",
			LatencyMs:     time.Since(start).Milliseconds(),
			CheckedAt:     now,
			Error:         safeErr,
			Hint:          "Verify the attached vault credential matches the upstream authentication scheme.",
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		safeErr := mcp.SanitizeError(err, cred)
		return ConnectionCheckResult{
			ApplicationID: conn.ApplicationID,
			ConnectionID:  conn.ID,
			Protocol:      conn.Protocol,
			Transport:     conn.Transport,
			BaseURL:       conn.BaseURL,
			Healthy:       false,
			HealthStatus:  "unhealthy",
			LatencyMs:     time.Since(start).Milliseconds(),
			CheckedAt:     now,
			Error:         safeErr,
			Hint:          "Verify the upstream host is reachable over HTTPS and TLS certificates are valid.",
		}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	// Fallback to GET if upstream does not support HEAD on its base URL.
	if resp.StatusCode == http.StatusMethodNotAllowed {
		getReq, getErr := http.NewRequestWithContext(ctx, http.MethodGet, validatedURL.String(), nil)
		if getErr == nil && injectRESTCredential(getReq, cred) == nil {
			if getResp, doErr := client.Do(getReq); doErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(getResp.Body, 4096))
				_ = getResp.Body.Close()
				resp = getResp
			}
		}
	}

	latency := time.Since(start).Milliseconds()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return ConnectionCheckResult{
			ApplicationID: conn.ApplicationID,
			ConnectionID:  conn.ID,
			Protocol:      conn.Protocol,
			Transport:     conn.Transport,
			BaseURL:       conn.BaseURL,
			Healthy:       false,
			HealthStatus:  "unhealthy",
			LatencyMs:     latency,
			CheckedAt:     now,
			HTTPStatus:    resp.StatusCode,
			Error:         fmt.Sprintf("upstream rejected credentials (HTTP %d)", resp.StatusCode),
			Hint:          "Rotate the credential via `zel secret rotate` or verify header/token permissions.",
		}
	}
	if resp.StatusCode >= 500 {
		return ConnectionCheckResult{
			ApplicationID: conn.ApplicationID,
			ConnectionID:  conn.ID,
			Protocol:      conn.Protocol,
			Transport:     conn.Transport,
			BaseURL:       conn.BaseURL,
			Healthy:       false,
			HealthStatus:  "unhealthy",
			LatencyMs:     latency,
			CheckedAt:     now,
			HTTPStatus:    resp.StatusCode,
			Error:         fmt.Sprintf("upstream returned server error (HTTP %d)", resp.StatusCode),
			Hint:          "Upstream REST service returned a 5xx status; check upstream service health.",
		}
	}

	return ConnectionCheckResult{
		ApplicationID: conn.ApplicationID,
		ConnectionID:  conn.ID,
		Protocol:      conn.Protocol,
		Transport:     conn.Transport,
		BaseURL:       conn.BaseURL,
		Healthy:       true,
		HealthStatus:  "healthy",
		LatencyMs:     latency,
		CheckedAt:     now,
		HTTPStatus:    resp.StatusCode,
	}
}

func injectRESTCredential(req *http.Request, cred *vault.DecryptedCredential) error {
	if cred == nil {
		return nil
	}
	switch cred.CredentialType {
	case vault.TypeAPIKey:
		if strings.EqualFold(strings.TrimSpace(cred.Secret.In), "query") {
			param := strings.TrimSpace(cred.Secret.QueryParam)
			if param == "" {
				param = "api_key"
			}
			q := req.URL.Query()
			q.Set(param, cred.Secret.APIKey)
			req.URL.RawQuery = q.Encode()
			return nil
		}
		header := strings.TrimSpace(cred.Secret.HeaderName)
		if header == "" {
			header = "X-API-Key"
		}
		req.Header.Set(header, cred.Secret.APIKey)
		return nil
	case vault.TypeBearer:
		req.Header.Set("Authorization", "Bearer "+cred.Secret.Token)
		return nil
	case vault.TypeBasic:
		req.SetBasicAuth(cred.Secret.Username, cred.Secret.Password)
		return nil
	case vault.TypeOAuth2:
		if strings.TrimSpace(cred.Secret.AccessToken) == "" {
			return fmt.Errorf("oauth2 credential missing access_token")
		}
		req.Header.Set("Authorization", "Bearer "+cred.Secret.AccessToken)
		return nil
	default:
		return fmt.Errorf("unsupported credential type %q", cred.CredentialType)
	}
}

func buildMCPDiagnosticHint(errMsg string, transport mcp.Transport) string {
	lower := strings.ToLower(errMsg)
	switch {
	case strings.Contains(lower, "401") || strings.Contains(lower, "403") || strings.Contains(lower, "authentication"):
		return "Upstream MCP server rejected authentication. Verify your vault credential (`zel secret list`) or rotate the secret."
	case strings.Contains(lower, "endpoint") && transport == mcp.TransportSSE:
		return "Legacy SSE handshake did not receive an `event: endpoint` frame. If the server uses Streamable HTTP, retry with `--transport streamable-http`."
	case strings.Contains(lower, "405") || strings.Contains(lower, "404"):
		if transport == mcp.TransportStreamableHTTP {
			return "Endpoint rejected Streamable HTTP POST. Verify the MCP path (e.g., `/mcp`) or retry with `--transport sse` for legacy HTTP+SSE servers."
		}
		return "Endpoint rejected SSE GET handshake. Verify the SSE path (e.g., `/sse`) or retry with `--transport streamable-http`."
	default:
		return "Verify the upstream MCP server URL is reachable and speaks JSON-RPC 2.0 over MCP."
	}
}

var ErrUpstreamFailure = errors.New("upstream service failure")

func wrapUpstreamMCPError(err error) error {
	if errors.Is(err, mcp.ErrInvalidMCPServer) || errors.Is(err, netguard.ErrUnsafeURL) {
		return ErrInvalidInput
	}
	return ErrUpstreamFailure
}

func (s *PostgresStore) UpdateConnectionHealth(ctx context.Context, workspaceID, appID, healthStatus, lastError string, checkedAt time.Time) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE connections
		SET health_status = $1, last_error = $2, last_checked_at = $3, updated_at = $3
		WHERE workspace_id = $4 AND application_id = $5
	`, healthStatus, lastError, checkedAt, workspaceID, appID)
	if err != nil {
		return mapDBError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Keep json import active for audit metadata serialization if extended.
var _ = json.Marshal
