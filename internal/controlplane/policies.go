package controlplane

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"zel/internal/policy"
)

type CreatePolicyInput struct {
	Name                string   `json:"name"`
	ScopeType           string   `json:"scope_type"` // "workspace" | "application" | "capability" | "agent"
	TargetID            *string  `json:"target_id,omitempty"`
	AgentID             *string  `json:"agent_id,omitempty"`
	Effect              string   `json:"effect"` // "allow" | "deny"
	AllowedScopes       []string `json:"allowed_scopes,omitempty"`
	RequireConfirmation bool     `json:"require_confirmation"`
	RateLimitRPM        *int     `json:"rate_limit_rpm,omitempty"`
	Enabled             *bool    `json:"enabled,omitempty"`
}

type UpdatePolicyInput struct {
	Name                *string   `json:"name,omitempty"`
	Effect              *string   `json:"effect,omitempty"`
	AllowedScopes       *[]string `json:"allowed_scopes,omitempty"`
	RequireConfirmation *bool     `json:"require_confirmation,omitempty"`
	RateLimitRPM        *int      `json:"rate_limit_rpm,omitempty"`
	Enabled             *bool     `json:"enabled,omitempty"`
}

func (s *Service) CreatePolicy(ctx context.Context, workspaceID, actorID string, in CreatePolicyInput) (policy.Rule, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return policy.Rule{}, fmt.Errorf("%w: policy name is required", ErrInvalidInput)
	}

	scopeType := policy.ScopeType(strings.ToLower(strings.TrimSpace(in.ScopeType)))
	switch scopeType {
	case policy.ScopeWorkspace, policy.ScopeApplication, policy.ScopeCapability, policy.ScopeAgent:
	default:
		return policy.Rule{}, fmt.Errorf("%w: invalid scope_type %q", ErrInvalidInput, in.ScopeType)
	}

	effect := policy.Effect(strings.ToLower(strings.TrimSpace(in.Effect)))
	if effect != policy.EffectAllow && effect != policy.EffectDeny {
		return policy.Rule{}, fmt.Errorf("%w: effect must be 'allow' or 'deny'", ErrInvalidInput)
	}

	if (scopeType == policy.ScopeApplication || scopeType == policy.ScopeCapability) &&
		(in.TargetID == nil || strings.TrimSpace(*in.TargetID) == "") {
		return policy.Rule{}, fmt.Errorf("%w: target_id is required when scope_type is %s", ErrInvalidInput, scopeType)
	}
	if scopeType == policy.ScopeAgent &&
		(in.AgentID == nil || strings.TrimSpace(*in.AgentID) == "") &&
		(in.TargetID == nil || strings.TrimSpace(*in.TargetID) == "") {
		return policy.Rule{}, fmt.Errorf("%w: agent_id is required when scope_type is agent", ErrInvalidInput)
	}
	if in.RateLimitRPM != nil && *in.RateLimitRPM <= 0 {
		return policy.Rule{}, fmt.Errorf("%w: rate_limit_rpm must be greater than 0", ErrInvalidInput)
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	polID, err := prefixedHexID("pol_", 12)
	if err != nil {
		return policy.Rule{}, err
	}

	scopes := nonNilSlice(in.AllowedScopes)
	scopesJSON, _ := json.Marshal(scopes)
	now := time.Now().UTC()

	var rule policy.Rule
	var scopeOut, effectOut string
	err = s.pool.QueryRow(ctx, `
		INSERT INTO policies (
			id, workspace_id, name, scope_type, target_id, agent_id,
			effect, allowed_scopes, require_confirmation, rate_limit_rpm,
			enabled, created_by, created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10,
			$11, $12, $13, $13
		)
		RETURNING
			id, workspace_id, name, scope_type, target_id, agent_id,
			effect, require_confirmation, rate_limit_rpm,
			enabled, created_by, created_at, updated_at
	`,
		polID, workspaceID, name, string(scopeType), trimStringPtr(in.TargetID), trimStringPtr(in.AgentID),
		string(effect), scopesJSON, in.RequireConfirmation, in.RateLimitRPM,
		enabled, actorID, now,
	).Scan(
		&rule.ID, &rule.WorkspaceID, &rule.Name, &scopeOut, &rule.TargetID, &rule.AgentID,
		&effectOut, &rule.RequireConfirmation, &rule.RateLimitRPM,
		&rule.Enabled, &rule.CreatedBy, &rule.CreatedAt, &rule.UpdatedAt,
	)
	if err != nil {
		return policy.Rule{}, fmt.Errorf("insert policy: %w", err)
	}
	rule.ScopeType = policy.ScopeType(scopeOut)
	rule.Effect = policy.Effect(effectOut)
	rule.AllowedScopes = scopes
	return rule, nil
}

func (s *Service) ListPolicies(ctx context.Context, workspaceID string) ([]policy.Rule, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT
			id, workspace_id, name, scope_type, target_id, agent_id,
			effect, allowed_scopes, require_confirmation, rate_limit_rpm,
			enabled, created_by, created_at, updated_at
		FROM policies
		WHERE workspace_id = $1
		ORDER BY created_at DESC
	`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("list policies: %w", err)
	}
	defer rows.Close()

	var out []policy.Rule
	for rows.Next() {
		var (
			r         policy.Rule
			scopeStr  string
			effectStr string
			scopesRaw []byte
		)
		if err := rows.Scan(
			&r.ID, &r.WorkspaceID, &r.Name, &scopeStr, &r.TargetID, &r.AgentID,
			&effectStr, &scopesRaw, &r.RequireConfirmation, &r.RateLimitRPM,
			&r.Enabled, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		r.ScopeType = policy.ScopeType(scopeStr)
		r.Effect = policy.Effect(effectStr)
		_ = json.Unmarshal(scopesRaw, &r.AllowedScopes)
		r.AllowedScopes = nonNilSlice(r.AllowedScopes)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Service) GetPolicy(ctx context.Context, workspaceID, policyID string) (policy.Rule, error) {
	var (
		r         policy.Rule
		scopeStr  string
		effectStr string
		scopesRaw []byte
	)
	err := s.pool.QueryRow(ctx, `
		SELECT
			id, workspace_id, name, scope_type, target_id, agent_id,
			effect, allowed_scopes, require_confirmation, rate_limit_rpm,
			enabled, created_by, created_at, updated_at
		FROM policies
		WHERE workspace_id = $1 AND id = $2
	`, workspaceID, policyID).Scan(
		&r.ID, &r.WorkspaceID, &r.Name, &scopeStr, &r.TargetID, &r.AgentID,
		&effectStr, &scopesRaw, &r.RequireConfirmation, &r.RateLimitRPM,
		&r.Enabled, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.Rule{}, ErrNotFound
		}
		return policy.Rule{}, err
	}
	r.ScopeType = policy.ScopeType(scopeStr)
	r.Effect = policy.Effect(effectStr)
	_ = json.Unmarshal(scopesRaw, &r.AllowedScopes)
	r.AllowedScopes = nonNilSlice(r.AllowedScopes)
	return r, nil
}

func (s *Service) UpdatePolicy(ctx context.Context, workspaceID, policyID string, in UpdatePolicyInput) (policy.Rule, error) {
	current, err := s.GetPolicy(ctx, workspaceID, policyID)
	if err != nil {
		return policy.Rule{}, err
	}
	if in.Name != nil {
		trimmed := strings.TrimSpace(*in.Name)
		if trimmed == "" {
			return policy.Rule{}, fmt.Errorf("%w: name cannot be empty", ErrInvalidInput)
		}
		current.Name = trimmed
	}
	if in.Effect != nil {
		eff := policy.Effect(strings.ToLower(strings.TrimSpace(*in.Effect)))
		if eff != policy.EffectAllow && eff != policy.EffectDeny {
			return policy.Rule{}, fmt.Errorf("%w: effect must be 'allow' or 'deny'", ErrInvalidInput)
		}
		current.Effect = eff
	}
	if in.AllowedScopes != nil {
		current.AllowedScopes = nonNilSlice(*in.AllowedScopes)
	}
	if in.RequireConfirmation != nil {
		current.RequireConfirmation = *in.RequireConfirmation
	}
	if in.RateLimitRPM != nil {
		if *in.RateLimitRPM <= 0 {
			return policy.Rule{}, fmt.Errorf("%w: rate_limit_rpm must be greater than 0", ErrInvalidInput)
		}
		current.RateLimitRPM = in.RateLimitRPM
	}
	if in.Enabled != nil {
		current.Enabled = *in.Enabled
	}

	scopesJSON, _ := json.Marshal(current.AllowedScopes)
	current.UpdatedAt = time.Now().UTC()

	_, err = s.pool.Exec(ctx, `
		UPDATE policies
		SET
			name = $3,
			effect = $4,
			allowed_scopes = $5,
			require_confirmation = $6,
			rate_limit_rpm = $7,
			enabled = $8,
			updated_at = $9
		WHERE workspace_id = $1 AND id = $2
	`, workspaceID, policyID, current.Name, string(current.Effect), scopesJSON,
		current.RequireConfirmation, current.RateLimitRPM, current.Enabled, current.UpdatedAt)
	if err != nil {
		return policy.Rule{}, fmt.Errorf("update policy: %w", err)
	}
	return current, nil
}

func (s *Service) DeletePolicy(ctx context.Context, workspaceID, policyID string) error {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM policies
		WHERE workspace_id = $1 AND id = $2
	`, workspaceID, policyID)
	if err != nil {
		return fmt.Errorf("delete policy: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (h *Handler) RegisterPolicyRoutes(mux *http.ServeMux, protect func(http.Handler) http.Handler) {
	mux.Handle("POST /v1/policies", protect(http.HandlerFunc(h.HandleCreatePolicy)))
	mux.Handle("GET /v1/policies", protect(http.HandlerFunc(h.HandleListPolicies)))
	mux.Handle("PATCH /v1/policies/{id}", protect(http.HandlerFunc(h.HandleUpdatePolicy)))
	mux.Handle("DELETE /v1/policies/{id}", protect(http.HandlerFunc(h.HandleDeletePolicy)))
}

func (h *Handler) HandleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	tenant, ok := TenantFromContext(r.Context())
	if !ok || tenant.WorkspaceID == "" || tenant.DeveloperID == "" {
		writeError(w, r, ErrForbidden)
		return
	}
	if tenant.Role != RoleOwner && tenant.Role != RoleAdmin {
		writeError(w, r, ErrForbidden)
		return
	}
	var in CreatePolicyInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, r, fmt.Errorf("%w: invalid JSON request body", ErrInvalidInput))
		return
	}
	created, err := h.svc.CreatePolicy(r.Context(), tenant.WorkspaceID, tenant.DeveloperID, in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"policy": created})
}

func (h *Handler) HandleListPolicies(w http.ResponseWriter, r *http.Request) {
	tenant, ok := TenantFromContext(r.Context())
	if !ok || tenant.WorkspaceID == "" || tenant.DeveloperID == "" {
		writeError(w, r, ErrForbidden)
		return
	}
	if tenant.Role != RoleOwner && tenant.Role != RoleAdmin {
		writeError(w, r, ErrForbidden)
		return
	}
	rules, err := h.svc.ListPolicies(r.Context(), tenant.WorkspaceID)
	if err != nil {
		writeError(w, r, err)
		return
	}
	if rules == nil {
		rules = []policy.Rule{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": rules})
}

func (h *Handler) HandleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	tenant, ok := TenantFromContext(r.Context())
	if !ok || tenant.WorkspaceID == "" || tenant.DeveloperID == "" {
		writeError(w, r, ErrForbidden)
		return
	}
	if tenant.Role != RoleOwner && tenant.Role != RoleAdmin {
		writeError(w, r, ErrForbidden)
		return
	}
	var in UpdatePolicyInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, r, fmt.Errorf("%w: invalid JSON request body", ErrInvalidInput))
		return
	}
	updated, err := h.svc.UpdatePolicy(r.Context(), tenant.WorkspaceID, r.PathValue("id"), in)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": updated})
}

func (h *Handler) HandleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	tenant, ok := TenantFromContext(r.Context())
	if !ok || tenant.WorkspaceID == "" || tenant.DeveloperID == "" {
		writeError(w, r, ErrForbidden)
		return
	}
	if tenant.Role != RoleOwner && tenant.Role != RoleAdmin {
		writeError(w, r, ErrForbidden)
		return
	}
	if err := h.svc.DeletePolicy(r.Context(), tenant.WorkspaceID, r.PathValue("id")); err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func trimStringPtr(in *string) *string {
	if in == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*in)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func prefixedHexID(prefix string, numBytes int) (string, error) {
	raw := make([]byte, numBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate prefixed identifier: %w", err)
	}
	return prefix + hex.EncodeToString(raw), nil
}

func nonNilSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	out := append([]string(nil), in...)
	return out
}
