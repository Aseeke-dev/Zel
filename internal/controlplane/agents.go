package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type AgentClient struct {
	ID                    string     `json:"id"`
	WorkspaceID           string     `json:"workspace_id"`
	Name                  string     `json:"name"`
	Description           string     `json:"description"`
	Status                string     `json:"status"`
	AllowedApplicationIDs []string   `json:"allowed_application_ids"`
	Scopes                []string   `json:"scopes"`
	CreatedBy             string     `json:"created_by"`
	CreatedAt             time.Time  `json:"created_at"`
	RevokedAt             *time.Time `json:"revoked_at,omitempty"`
}

type AgentCredentialSummary struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id"`
	AgentID     string     `json:"agent_id"`
	Label       string     `json:"label"`
	KeyPrefix   string     `json:"key_prefix"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type MintedAgentCredential struct {
	AgentCredentialSummary
	Token string `json:"token"`
}

type AgentDelegation struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id"`
	AgentID     string     `json:"agent_id"`
	PrincipalID string     `json:"principal_id"`
	Scopes      []string   `json:"scopes"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}

type CreateAgentInput struct {
	Name                  string   `json:"name"`
	Description           string   `json:"description"`
	AllowedApplicationIDs []string `json:"allowed_application_ids"`
	Scopes                []string `json:"scopes"`
	InitialCredential     bool     `json:"initial_credential"`
	CredentialLabel       string   `json:"credential_label"`
	ExpiresInHours        int      `json:"expires_in_hours"`
}

type UpdateAgentInput struct {
	Name                  *string   `json:"name,omitempty"`
	Description           *string   `json:"description,omitempty"`
	Status                *string   `json:"status,omitempty"`
	AllowedApplicationIDs *[]string `json:"allowed_application_ids,omitempty"`
	Scopes                *[]string `json:"scopes,omitempty"`
}

type CreateAgentCredentialInput struct {
	Label          string `json:"label"`
	ExpiresInHours int    `json:"expires_in_hours"`
}

type CreateAgentDelegationInput struct {
	PrincipalID string   `json:"principal_id"`
	Scopes      []string `json:"scopes"`
}

func (s *Service) CreateAgent(ctx context.Context, workspaceID, actorID string, in CreateAgentInput) (AgentClient, *MintedAgentCredential, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || strings.TrimSpace(workspaceID) == "" || strings.TrimSpace(actorID) == "" {
		return AgentClient{}, nil, fmt.Errorf("%w: workspace, actor, and agent name are required", ErrInvalidInput)
	}
	if err := validateExpiryHours(in.ExpiresInHours); err != nil {
		return AgentClient{}, nil, err
	}
	agentID, err := NewID("agt")
	if err != nil {
		return AgentClient{}, nil, err
	}
	allowedApps := normalizeStringList(in.AllowedApplicationIDs)
	scopes := normalizeStringList(in.Scopes)
	allowedJSON, err := json.Marshal(allowedApps)
	if err != nil {
		return AgentClient{}, nil, fmt.Errorf("marshal agent application allowlist: %w", err)
	}
	scopesJSON, err := json.Marshal(scopes)
	if err != nil {
		return AgentClient{}, nil, fmt.Errorf("marshal agent scopes: %w", err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return AgentClient{}, nil, fmt.Errorf("begin create agent transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := time.Now().UTC()
	var agent AgentClient
	err = tx.QueryRow(ctx, `
		INSERT INTO agent_clients (
			id, workspace_id, name, description, status,
			allowed_application_ids, scopes, created_by, created_at
		) VALUES ($1, $2, $3, $4, 'active', $5, $6, $7, $8)
		RETURNING id, workspace_id, name, description, status, created_by, created_at
	`, agentID, workspaceID, name, strings.TrimSpace(in.Description), allowedJSON, scopesJSON, actorID, now).Scan(
		&agent.ID, &agent.WorkspaceID, &agent.Name, &agent.Description, &agent.Status, &agent.CreatedBy, &agent.CreatedAt,
	)
	if err != nil {
		return AgentClient{}, nil, fmt.Errorf("create agent client: %w", err)
	}
	agent.AllowedApplicationIDs = allowedApps
	agent.Scopes = scopes

	var minted *MintedAgentCredential
	if in.InitialCredential {
		label := strings.TrimSpace(in.CredentialLabel)
		if label == "" {
			label = "default"
		}
		credential, err := insertAgentCredential(ctx, tx, workspaceID, agent.ID, CreateAgentCredentialInput{
			Label:          label,
			ExpiresInHours: in.ExpiresInHours,
		})
		if err != nil {
			return AgentClient{}, nil, err
		}
		minted = &credential
	}
	if err := tx.Commit(ctx); err != nil {
		return AgentClient{}, nil, fmt.Errorf("commit create agent transaction: %w", err)
	}
	return agent, minted, nil
}

func (s *Service) ListAgents(ctx context.Context, workspaceID string) ([]AgentClient, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, workspace_id, name, description, status,
		       allowed_application_ids, scopes, created_by, created_at, revoked_at
		FROM agent_clients
		WHERE workspace_id = $1
		ORDER BY created_at DESC
	`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("list agent clients: %w", err)
	}
	defer rows.Close()

	var out []AgentClient
	for rows.Next() {
		var (
			a          AgentClient
			allowedRaw []byte
			scopesRaw  []byte
		)
		if err := rows.Scan(
			&a.ID, &a.WorkspaceID, &a.Name, &a.Description, &a.Status,
			&allowedRaw, &scopesRaw, &a.CreatedBy, &a.CreatedAt, &a.RevokedAt,
		); err != nil {
			return nil, fmt.Errorf("scan agent client: %w", err)
		}
		if err := decodeAgentLists(allowedRaw, scopesRaw, &a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate agent clients: %w", err)
	}
	return out, nil
}

func (s *Service) GetAgent(ctx context.Context, workspaceID, agentID string) (AgentClient, []AgentCredentialSummary, error) {
	var (
		a          AgentClient
		allowedRaw []byte
		scopesRaw  []byte
	)
	err := s.pool.QueryRow(ctx, `
		SELECT id, workspace_id, name, description, status,
		       allowed_application_ids, scopes, created_by, created_at, revoked_at
		FROM agent_clients
		WHERE workspace_id = $1 AND id = $2
	`, workspaceID, agentID).Scan(
		&a.ID, &a.WorkspaceID, &a.Name, &a.Description, &a.Status,
		&allowedRaw, &scopesRaw, &a.CreatedBy, &a.CreatedAt, &a.RevokedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AgentClient{}, nil, ErrNotFound
		}
		return AgentClient{}, nil, fmt.Errorf("get agent client: %w", err)
	}
	if err := decodeAgentLists(allowedRaw, scopesRaw, &a); err != nil {
		return AgentClient{}, nil, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, workspace_id, agent_id, label, key_prefix, expires_at, revoked_at, last_used_at, created_at
		FROM agent_credentials
		WHERE workspace_id = $1 AND agent_id = $2
		ORDER BY created_at DESC
	`, workspaceID, agentID)
	if err != nil {
		return AgentClient{}, nil, fmt.Errorf("list agent credentials: %w", err)
	}
	defer rows.Close()

	var credentials []AgentCredentialSummary
	for rows.Next() {
		var credential AgentCredentialSummary
		if err := rows.Scan(
			&credential.ID, &credential.WorkspaceID, &credential.AgentID,
			&credential.Label, &credential.KeyPrefix, &credential.ExpiresAt,
			&credential.RevokedAt, &credential.LastUsedAt, &credential.CreatedAt,
		); err != nil {
			return AgentClient{}, nil, fmt.Errorf("scan agent credential: %w", err)
		}
		credentials = append(credentials, credential)
	}
	if err := rows.Err(); err != nil {
		return AgentClient{}, nil, fmt.Errorf("iterate agent credentials: %w", err)
	}
	return a, credentials, nil
}

func (s *Service) UpdateAgent(ctx context.Context, workspaceID, agentID string, in UpdateAgentInput) (AgentClient, error) {
	current, _, err := s.GetAgent(ctx, workspaceID, agentID)
	if err != nil {
		return AgentClient{}, err
	}
	if current.Status == "revoked" {
		return AgentClient{}, fmt.Errorf("%w: revoked agent clients cannot be modified", ErrInvalidInput)
	}
	if in.Name != nil {
		current.Name = strings.TrimSpace(*in.Name)
		if current.Name == "" {
			return AgentClient{}, fmt.Errorf("%w: name cannot be empty", ErrInvalidInput)
		}
	}
	if in.Description != nil {
		current.Description = strings.TrimSpace(*in.Description)
	}
	if in.Status != nil {
		status := strings.ToLower(strings.TrimSpace(*in.Status))
		if status != "active" && status != "suspended" {
			return AgentClient{}, fmt.Errorf("%w: status must be active or suspended", ErrInvalidInput)
		}
		current.Status = status
	}
	if in.AllowedApplicationIDs != nil {
		current.AllowedApplicationIDs = normalizeStringList(*in.AllowedApplicationIDs)
	}
	if in.Scopes != nil {
		current.Scopes = normalizeStringList(*in.Scopes)
	}
	allowedJSON, err := json.Marshal(current.AllowedApplicationIDs)
	if err != nil {
		return AgentClient{}, fmt.Errorf("marshal agent application allowlist: %w", err)
	}
	scopesJSON, err := json.Marshal(current.Scopes)
	if err != nil {
		return AgentClient{}, fmt.Errorf("marshal agent scopes: %w", err)
	}

	tag, err := s.pool.Exec(ctx, `
		UPDATE agent_clients
		SET name = $3, description = $4, status = $5, allowed_application_ids = $6, scopes = $7
		WHERE workspace_id = $1 AND id = $2 AND status <> 'revoked'
	`, workspaceID, agentID, current.Name, current.Description, current.Status, allowedJSON, scopesJSON)
	if err != nil {
		return AgentClient{}, fmt.Errorf("update agent client: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return AgentClient{}, ErrNotFound
	}
	return current, nil
}

func (s *Service) CreateAgentCredential(ctx context.Context, workspaceID, agentID string, in CreateAgentCredentialInput) (MintedAgentCredential, error) {
	if err := validateExpiryHours(in.ExpiresInHours); err != nil {
		return MintedAgentCredential{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return MintedAgentCredential{}, fmt.Errorf("begin create agent credential transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	minted, err := insertAgentCredential(ctx, tx, workspaceID, agentID, in)
	if err != nil {
		return MintedAgentCredential{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return MintedAgentCredential{}, fmt.Errorf("commit create agent credential transaction: %w", err)
	}
	return minted, nil
}

func insertAgentCredential(ctx context.Context, tx pgx.Tx, workspaceID, agentID string, in CreateAgentCredentialInput) (MintedAgentCredential, error) {
	var status string
	err := tx.QueryRow(ctx, `
		SELECT status FROM agent_clients
		WHERE workspace_id = $1 AND id = $2
		FOR UPDATE
	`, workspaceID, agentID).Scan(&status)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return MintedAgentCredential{}, ErrNotFound
		}
		return MintedAgentCredential{}, fmt.Errorf("load agent before issuing credential: %w", err)
	}
	if status != "active" {
		return MintedAgentCredential{}, fmt.Errorf("%w: credentials can only be issued to active agents", ErrInvalidInput)
	}

	credentialID, err := NewID("agk")
	if err != nil {
		return MintedAgentCredential{}, err
	}
	tokenSuffix, err := randomHex(24)
	if err != nil {
		return MintedAgentCredential{}, err
	}
	token := "zel_agt_" + tokenSuffix
	digest := sha256.Sum256([]byte(token))
	keyHash := hex.EncodeToString(digest[:])
	keyPrefix := token[:16]
	label := strings.TrimSpace(in.Label)
	if label == "" {
		label = "default"
	}
	var expiresAt *time.Time
	if in.ExpiresInHours > 0 {
		expiry := time.Now().UTC().Add(time.Duration(in.ExpiresInHours) * time.Hour)
		expiresAt = &expiry
	}
	var minted MintedAgentCredential
	err = tx.QueryRow(ctx, `
		INSERT INTO agent_credentials (
			id, workspace_id, agent_id, label, key_prefix, key_hash, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, workspace_id, agent_id, label, key_prefix, expires_at, revoked_at, last_used_at, created_at
	`, credentialID, workspaceID, agentID, label, keyPrefix, keyHash, expiresAt).Scan(
		&minted.ID, &minted.WorkspaceID, &minted.AgentID, &minted.Label,
		&minted.KeyPrefix, &minted.ExpiresAt, &minted.RevokedAt,
		&minted.LastUsedAt, &minted.CreatedAt,
	)
	if err != nil {
		return MintedAgentCredential{}, fmt.Errorf("insert agent credential: %w", err)
	}
	minted.Token = token
	return minted, nil
}

func (s *Service) RevokeAgent(ctx context.Context, workspaceID, agentID string) (AgentClient, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return AgentClient{}, fmt.Errorf("begin revoke agent transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	now := time.Now().UTC()
	tag, err := tx.Exec(ctx, `
		UPDATE agent_clients
		SET status = 'revoked', revoked_at = COALESCE(revoked_at, $3)
		WHERE workspace_id = $1 AND id = $2
	`, workspaceID, agentID, now)
	if err != nil {
		return AgentClient{}, fmt.Errorf("revoke agent client: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return AgentClient{}, ErrNotFound
	}
	if _, err := tx.Exec(ctx, `
		UPDATE agent_credentials
		SET revoked_at = COALESCE(revoked_at, $3)
		WHERE workspace_id = $1 AND agent_id = $2
	`, workspaceID, agentID, now); err != nil {
		return AgentClient{}, fmt.Errorf("revoke agent credentials: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE agent_delegations
		SET revoked_at = COALESCE(revoked_at, $3)
		WHERE workspace_id = $1 AND agent_id = $2
	`, workspaceID, agentID, now); err != nil {
		return AgentClient{}, fmt.Errorf("revoke agent delegations: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return AgentClient{}, fmt.Errorf("commit revoke agent transaction: %w", err)
	}
	agent, _, err := s.GetAgent(ctx, workspaceID, agentID)
	return agent, err
}

func (s *Service) RevokeAgentCredential(ctx context.Context, workspaceID, agentID, credentialID string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE agent_credentials
		SET revoked_at = COALESCE(revoked_at, NOW())
		WHERE workspace_id = $1 AND agent_id = $2 AND id = $3
	`, workspaceID, agentID, credentialID)
	if err != nil {
		return fmt.Errorf("revoke agent credential: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Service) CreateAgentDelegation(ctx context.Context, workspaceID, actorID, agentID string, in CreateAgentDelegationInput) (AgentDelegation, error) {
	principalID := strings.TrimSpace(in.PrincipalID)
	if principalID == "" {
		return AgentDelegation{}, fmt.Errorf("%w: principal_id is required", ErrInvalidInput)
	}
	scopes := normalizeStringList(in.Scopes)
	scopesJSON, err := json.Marshal(scopes)
	if err != nil {
		return AgentDelegation{}, fmt.Errorf("marshal delegated scopes: %w", err)
	}
	id, err := NewID("dlg")
	if err != nil {
		return AgentDelegation{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return AgentDelegation{}, fmt.Errorf("begin create agent delegation transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var status string
	err = tx.QueryRow(ctx, `
		SELECT status FROM agent_clients
		WHERE workspace_id = $1 AND id = $2
		FOR UPDATE
	`, workspaceID, agentID).Scan(&status)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AgentDelegation{}, ErrNotFound
		}
		return AgentDelegation{}, fmt.Errorf("load agent before granting delegation: %w", err)
	}
	if status == "revoked" {
		return AgentDelegation{}, fmt.Errorf("%w: cannot grant access to a revoked agent", ErrInvalidInput)
	}
	var memberExists bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM workspace_members
			WHERE workspace_id = $1 AND developer_id = $2
		)
	`, workspaceID, principalID).Scan(&memberExists); err != nil {
		return AgentDelegation{}, fmt.Errorf("verify delegation principal membership: %w", err)
	}
	if !memberExists {
		return AgentDelegation{}, fmt.Errorf("%w: principal must be an active workspace member", ErrInvalidInput)
	}
	now := time.Now().UTC()
	var grant AgentDelegation
	err = tx.QueryRow(ctx, `
		INSERT INTO agent_delegations (
			id, workspace_id, agent_id, principal_id, scopes, created_by, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (workspace_id, agent_id, principal_id) WHERE revoked_at IS NULL
		DO UPDATE SET scopes = EXCLUDED.scopes, created_by = EXCLUDED.created_by, created_at = EXCLUDED.created_at
		RETURNING id, workspace_id, agent_id, principal_id, scopes, created_by, created_at, revoked_at
	`, id, workspaceID, agentID, principalID, scopesJSON, actorID, now).Scan(
		&grant.ID, &grant.WorkspaceID, &grant.AgentID, &grant.PrincipalID,
		&scopesJSON, &grant.CreatedBy, &grant.CreatedAt, &grant.RevokedAt,
	)
	if err != nil {
		return AgentDelegation{}, fmt.Errorf("create agent delegation: %w", err)
	}
	if err := json.Unmarshal(scopesJSON, &grant.Scopes); err != nil {
		return AgentDelegation{}, fmt.Errorf("decode returned delegated scopes: %w", err)
	}
	if grant.Scopes == nil {
		grant.Scopes = []string{}
	}
	if err := tx.Commit(ctx); err != nil {
		return AgentDelegation{}, fmt.Errorf("commit create agent delegation transaction: %w", err)
	}
	return grant, nil
}

func (s *Service) ListAgentDelegations(ctx context.Context, workspaceID, agentID string) ([]AgentDelegation, error) {
	if _, _, err := s.GetAgent(ctx, workspaceID, agentID); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, workspace_id, agent_id, principal_id, scopes, created_by, created_at, revoked_at
		FROM agent_delegations
		WHERE workspace_id = $1 AND agent_id = $2 AND revoked_at IS NULL
		ORDER BY created_at DESC
	`, workspaceID, agentID)
	if err != nil {
		return nil, fmt.Errorf("list agent delegations: %w", err)
	}
	defer rows.Close()
	var grants []AgentDelegation
	for rows.Next() {
		var grant AgentDelegation
		var raw []byte
		if err := rows.Scan(
			&grant.ID, &grant.WorkspaceID, &grant.AgentID, &grant.PrincipalID,
			&raw, &grant.CreatedBy, &grant.CreatedAt, &grant.RevokedAt,
		); err != nil {
			return nil, fmt.Errorf("scan agent delegation: %w", err)
		}
		if err := json.Unmarshal(raw, &grant.Scopes); err != nil {
			return nil, fmt.Errorf("decode delegated scopes: %w", err)
		}
		if grant.Scopes == nil {
			grant.Scopes = []string{}
		}
		grants = append(grants, grant)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate agent delegations: %w", err)
	}
	return grants, nil
}

func (s *Service) RevokeAgentDelegation(ctx context.Context, workspaceID, agentID, principalID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin revoke agent delegation transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var lockedAgentID string
	if err := tx.QueryRow(ctx, `
		SELECT id FROM agent_clients
		WHERE workspace_id = $1 AND id = $2
		FOR UPDATE
	`, workspaceID, agentID).Scan(&lockedAgentID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("lock agent before revoking delegation: %w", err)
	}
	tag, err := tx.Exec(ctx, `
		UPDATE agent_delegations
		SET revoked_at = COALESCE(revoked_at, NOW())
		WHERE workspace_id = $1 AND agent_id = $2 AND principal_id = $3 AND revoked_at IS NULL
	`, workspaceID, agentID, principalID)
	if err != nil {
		return fmt.Errorf("revoke agent delegation: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit revoke agent delegation transaction: %w", err)
	}
	return nil
}

func decodeAgentLists(allowedRaw, scopesRaw []byte, agent *AgentClient) error {
	if err := json.Unmarshal(allowedRaw, &agent.AllowedApplicationIDs); err != nil {
		return fmt.Errorf("decode agent application allowlist: %w", err)
	}
	if err := json.Unmarshal(scopesRaw, &agent.Scopes); err != nil {
		return fmt.Errorf("decode agent scopes: %w", err)
	}
	if agent.AllowedApplicationIDs == nil {
		agent.AllowedApplicationIDs = []string{}
	}
	if agent.Scopes == nil {
		agent.Scopes = []string{}
	}
	return nil
}

func normalizeStringList(values []string) []string {
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func validateExpiryHours(hours int) error {
	if hours < 0 || hours > 24*365*10 {
		return fmt.Errorf("%w: expires_in_hours must be between 0 and 87600", ErrInvalidInput)
	}
	return nil
}

func randomHex(bytes int) (string, error) {
	raw := make([]byte, bytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

func (h *Handler) SetOnAgentRevoked(callback func(workspaceID, agentID string)) {
	h.onAgentRevoked = callback
}

func (h *Handler) RegisterAgentRoutes(mux *http.ServeMux, protect func(http.Handler) http.Handler) {
	mux.Handle("POST /v1/agents", protect(http.HandlerFunc(h.HandleCreateAgent)))
	mux.Handle("GET /v1/agents", protect(http.HandlerFunc(h.HandleListAgents)))
	mux.Handle("GET /v1/agents/{id}", protect(http.HandlerFunc(h.HandleGetAgent)))
	mux.Handle("PATCH /v1/agents/{id}", protect(http.HandlerFunc(h.HandleUpdateAgent)))
	mux.Handle("POST /v1/agents/{id}/credentials", protect(http.HandlerFunc(h.HandleCreateAgentCredential)))
	mux.Handle("POST /v1/agents/{id}/revoke", protect(http.HandlerFunc(h.HandleRevokeAgent)))
	mux.Handle("DELETE /v1/agents/{id}/credentials/{cred_id}", protect(http.HandlerFunc(h.HandleRevokeAgentCredential)))
	mux.Handle("GET /v1/agents/{id}/delegations", protect(http.HandlerFunc(h.HandleListAgentDelegations)))
	mux.Handle("POST /v1/agents/{id}/delegations", protect(http.HandlerFunc(h.HandleCreateAgentDelegation)))
	mux.Handle("DELETE /v1/agents/{id}/delegations/{principal_id}", protect(http.HandlerFunc(h.HandleRevokeAgentDelegation)))
}

func (h *Handler) agentAdminTenant(w http.ResponseWriter, r *http.Request) (TenantContext, bool) {
	tenant, ok := TenantFromContext(r.Context())
	if !ok || tenant.Workspace.ID == "" || tenant.Developer.ID == "" {
		writeError(w, r, ErrUnauthorized)
		return TenantContext{}, false
	}
	if tenant.Role != RoleOwner && tenant.Role != RoleAdmin {
		writeError(w, r, ErrForbidden)
		return TenantContext{}, false
	}
	return tenant, true
}

func (h *Handler) HandleCreateAgent(w http.ResponseWriter, r *http.Request) {
	tenant, ok := h.agentAdminTenant(w, r)
	if !ok {
		return
	}
	var in CreateAgentInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	agent, credential, err := h.svc.CreateAgent(r.Context(), tenant.Workspace.ID, tenant.Developer.ID, in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	response := map[string]any{"agent": agent}
	if credential != nil {
		response["credential"] = credential
	}
	writeJSON(w, http.StatusCreated, response)
}

func (h *Handler) HandleListAgents(w http.ResponseWriter, r *http.Request) {
	tenant, ok := h.agentAdminTenant(w, r)
	if !ok {
		return
	}
	agents, err := h.svc.ListAgents(r.Context(), tenant.Workspace.ID)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if agents == nil {
		agents = []AgentClient{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": agents})
}

func (h *Handler) HandleGetAgent(w http.ResponseWriter, r *http.Request) {
	tenant, ok := h.agentAdminTenant(w, r)
	if !ok {
		return
	}
	agent, credentials, err := h.svc.GetAgent(r.Context(), tenant.Workspace.ID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	delegations, err := h.svc.ListAgentDelegations(r.Context(), tenant.Workspace.ID, agent.ID)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if credentials == nil {
		credentials = []AgentCredentialSummary{}
	}
	if delegations == nil {
		delegations = []AgentDelegation{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"agent": agent, "credentials": credentials, "delegations": delegations,
	})
}

func (h *Handler) HandleUpdateAgent(w http.ResponseWriter, r *http.Request) {
	tenant, ok := h.agentAdminTenant(w, r)
	if !ok {
		return
	}
	var in UpdateAgentInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	agent, err := h.svc.UpdateAgent(r.Context(), tenant.Workspace.ID, r.PathValue("id"), in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if agent.Status != "active" && h.onAgentRevoked != nil {
		h.onAgentRevoked(tenant.Workspace.ID, agent.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent": agent})
}

func (h *Handler) HandleCreateAgentCredential(w http.ResponseWriter, r *http.Request) {
	tenant, ok := h.agentAdminTenant(w, r)
	if !ok {
		return
	}
	var in CreateAgentCredentialInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	credential, err := h.svc.CreateAgentCredential(r.Context(), tenant.Workspace.ID, r.PathValue("id"), in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"credential": credential})
}

func (h *Handler) HandleRevokeAgent(w http.ResponseWriter, r *http.Request) {
	tenant, ok := h.agentAdminTenant(w, r)
	if !ok {
		return
	}
	agent, err := h.svc.RevokeAgent(r.Context(), tenant.Workspace.ID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	if h.onAgentRevoked != nil {
		h.onAgentRevoked(tenant.Workspace.ID, agent.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent": agent})
}

func (h *Handler) HandleRevokeAgentCredential(w http.ResponseWriter, r *http.Request) {
	tenant, ok := h.agentAdminTenant(w, r)
	if !ok {
		return
	}
	agentID := r.PathValue("id")
	if err := h.svc.RevokeAgentCredential(r.Context(), tenant.Workspace.ID, agentID, r.PathValue("cred_id")); err != nil {
		writeError(w, r, err)
		return
	}
	if h.onAgentRevoked != nil {
		h.onAgentRevoked(tenant.Workspace.ID, agentID)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) HandleListAgentDelegations(w http.ResponseWriter, r *http.Request) {
	tenant, ok := h.agentAdminTenant(w, r)
	if !ok {
		return
	}
	grants, err := h.svc.ListAgentDelegations(r.Context(), tenant.Workspace.ID, r.PathValue("id"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	if grants == nil {
		grants = []AgentDelegation{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"delegations": grants})
}

func (h *Handler) HandleCreateAgentDelegation(w http.ResponseWriter, r *http.Request) {
	tenant, ok := h.agentAdminTenant(w, r)
	if !ok {
		return
	}
	var in CreateAgentDelegationInput
	if err := decodeStrictJSON(r, &in); err != nil {
		writeError(w, r, err)
		return
	}
	grant, err := h.svc.CreateAgentDelegation(r.Context(), tenant.Workspace.ID, tenant.Developer.ID, r.PathValue("id"), in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"delegation": grant})
}

func (h *Handler) HandleRevokeAgentDelegation(w http.ResponseWriter, r *http.Request) {
	tenant, ok := h.agentAdminTenant(w, r)
	if !ok {
		return
	}
	agentID := r.PathValue("id")
	if err := h.svc.RevokeAgentDelegation(r.Context(), tenant.Workspace.ID, agentID, r.PathValue("principal_id")); err != nil {
		writeError(w, r, err)
		return
	}
	if h.onAgentRevoked != nil {
		h.onAgentRevoked(tenant.Workspace.ID, agentID)
	}
	w.WriteHeader(http.StatusNoContent)
}
