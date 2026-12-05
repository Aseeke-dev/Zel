package middleware

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"zel/internal/controlplane"
	"zel/internal/policy"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const AgentTokenPrefix = "zel_agt_"

var (
	ErrAgentTokenInvalid         = errors.New("invalid or unrecognized agent token")
	ErrAgentTokenRevoked         = errors.New("agent credential or client has been revoked")
	ErrAgentTokenExpired         = errors.New("agent credential has expired")
	ErrAgentSuspended            = errors.New("agent client is suspended")
	ErrAgentDelegationNotGranted = errors.New("agent is not authorized to act for principal")
)

// AgentContext contains verified agent identity and server-resolved delegation grants.
type AgentContext struct {
	WorkspaceID           string
	WorkspaceQuotas       controlplane.TenantQuotas
	AgentID               string
	AgentName             string
	CredentialID          string
	AllowedApplicationIDs []string
	AgentScopes           []string
	PrincipalID           *string
	DelegatedScopes       []string
	EffectiveScopes       []string
}

type agentContextKey struct{}

func WithAgent(ctx context.Context, ac AgentContext) context.Context {
	return context.WithValue(ctx, agentContextKey{}, ac)
}

func AgentFromContext(ctx context.Context) (AgentContext, bool) {
	ac, ok := ctx.Value(agentContextKey{}).(AgentContext)
	return ac, ok
}

type AgentCredentialRecord struct {
	CredentialID          string
	WorkspaceID           string
	WorkspaceQuotas       controlplane.TenantQuotas
	AgentID               string
	AgentName             string
	AgentStatus           string
	AllowedApplicationIDs []string
	AgentScopes           []string
	ExpiresAt             *time.Time
	CredRevokedAt         *time.Time
	ClientRevokedAt       *time.Time
}

type AgentAuthenticator interface {
	LookupAgentByTokenHash(ctx context.Context, tokenHash string) (AgentCredentialRecord, error)
	ResolveDelegatedScopes(ctx context.Context, workspaceID, agentID, principalID string) ([]string, error)
	TouchAgentCredential(ctx context.Context, credentialID string) error
}

type PGAgentAuthenticator struct {
	pool *pgxpool.Pool
}

func NewPGAgentAuthenticator(pool *pgxpool.Pool) *PGAgentAuthenticator {
	return &PGAgentAuthenticator{pool: pool}
}

func (p *PGAgentAuthenticator) LookupAgentByTokenHash(ctx context.Context, tokenHash string) (AgentCredentialRecord, error) {
	if p == nil || p.pool == nil {
		return AgentCredentialRecord{}, errors.New("agent authenticator database pool is not configured")
	}
	var (
		rec             AgentCredentialRecord
		maxApplications int
		allowedRaw      []byte
		scopesRaw       []byte
	)
	err := p.pool.QueryRow(ctx, `
		SELECT cred.id, cred.workspace_id, ws.max_applications, ws.requests_per_sec, ws.burst_size,
		       cred.agent_id, cli.name, cli.status, cli.allowed_application_ids, cli.scopes,
		       cred.expires_at, cred.revoked_at, cli.revoked_at
		FROM agent_credentials cred
		JOIN agent_clients cli
		  ON cli.id = cred.agent_id AND cli.workspace_id = cred.workspace_id
		JOIN workspaces ws ON ws.id = cred.workspace_id
		WHERE cred.key_hash = $1
	`, tokenHash).Scan(
		&rec.CredentialID, &rec.WorkspaceID, &maxApplications,
		&rec.WorkspaceQuotas.RequestsPerSec, &rec.WorkspaceQuotas.BurstSize,
		&rec.AgentID, &rec.AgentName, &rec.AgentStatus, &allowedRaw, &scopesRaw, &rec.ExpiresAt,
		&rec.CredRevokedAt, &rec.ClientRevokedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AgentCredentialRecord{}, ErrAgentTokenInvalid
		}
		return AgentCredentialRecord{}, fmt.Errorf("lookup agent credential: %w", err)
	}
	if err := json.Unmarshal(allowedRaw, &rec.AllowedApplicationIDs); err != nil {
		return AgentCredentialRecord{}, fmt.Errorf("decode agent application allowlist: %w", err)
	}
	if err := json.Unmarshal(scopesRaw, &rec.AgentScopes); err != nil {
		return AgentCredentialRecord{}, fmt.Errorf("decode agent scopes: %w", err)
	}
	if rec.AllowedApplicationIDs == nil {
		rec.AllowedApplicationIDs = []string{}
	}
	if rec.AgentScopes == nil {
		rec.AgentScopes = []string{}
	}
	rec.WorkspaceQuotas.MaxApplications = maxApplications
	return rec, nil
}

func (p *PGAgentAuthenticator) ResolveDelegatedScopes(ctx context.Context, workspaceID, agentID, principalID string) ([]string, error) {
	if p == nil || p.pool == nil {
		return nil, errors.New("agent authenticator database pool is not configured")
	}
	var raw []byte
	err := p.pool.QueryRow(ctx, `
		SELECT delegation.scopes
		FROM agent_delegations delegation
		JOIN workspace_members member
		  ON member.workspace_id = delegation.workspace_id
		 AND member.developer_id = delegation.principal_id
		JOIN agent_clients agent
		  ON agent.id = delegation.agent_id
		 AND agent.workspace_id = delegation.workspace_id
		 AND agent.status = 'active'
		WHERE delegation.workspace_id = $1
		  AND delegation.agent_id = $2
		  AND delegation.principal_id = $3
		  AND delegation.revoked_at IS NULL
	`, workspaceID, agentID, principalID).Scan(&raw)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAgentDelegationNotGranted
		}
		return nil, fmt.Errorf("resolve agent delegation: %w", err)
	}
	var scopes []string
	if err := json.Unmarshal(raw, &scopes); err != nil {
		return nil, fmt.Errorf("decode delegated scopes: %w", err)
	}
	if scopes == nil {
		scopes = []string{}
	}
	return scopes, nil
}

func (p *PGAgentAuthenticator) TouchAgentCredential(ctx context.Context, credentialID string) error {
	if p == nil || p.pool == nil {
		return errors.New("agent authenticator database pool is not configured")
	}
	tag, err := p.pool.Exec(ctx, `
		UPDATE agent_credentials credential
		SET last_used_at = NOW()
		FROM agent_clients agent
		WHERE credential.id = $1
		  AND credential.agent_id = agent.id
		  AND credential.workspace_id = agent.workspace_id
		  AND credential.revoked_at IS NULL
		  AND (credential.expires_at IS NULL OR credential.expires_at > NOW())
		  AND agent.status = 'active'
		  AND agent.revoked_at IS NULL
	`, credentialID)
	if err != nil {
		return fmt.Errorf("update agent credential last-used time: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrAgentTokenRevoked
	}
	return nil
}

// HashAgentToken returns the SHA-256 digest of a raw agent bearer token.
func HashAgentToken(rawToken string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawToken)))
	return hex.EncodeToString(sum[:])
}

// AuthenticateAgentRequest validates the credential and resolves all delegation
// scopes from PostgreSQL. The delegated-scope header can only further narrow a grant.
func AuthenticateAgentRequest(ctx context.Context, auth AgentAuthenticator, r *http.Request) (AgentContext, int, string, error) {
	if auth == nil {
		return AgentContext{}, http.StatusInternalServerError, "internal_error", errors.New("agent authenticator is not configured")
	}
	rawToken := extractBearerToken(r.Header.Get("Authorization"))
	if !strings.HasPrefix(rawToken, AgentTokenPrefix) {
		return AgentContext{}, http.StatusUnauthorized, "unauthenticated", ErrAgentTokenInvalid
	}

	rec, err := auth.LookupAgentByTokenHash(ctx, HashAgentToken(rawToken))
	if err != nil {
		if errors.Is(err, ErrAgentTokenInvalid) {
			return AgentContext{}, http.StatusUnauthorized, "unauthenticated", ErrAgentTokenInvalid
		}
		return AgentContext{}, http.StatusInternalServerError, "internal_error", err
	}
	if rec.CredRevokedAt != nil || rec.ClientRevokedAt != nil || rec.AgentStatus == "revoked" {
		return AgentContext{}, http.StatusUnauthorized, "agent_revoked", ErrAgentTokenRevoked
	}
	if rec.AgentStatus != "active" {
		return AgentContext{}, http.StatusForbidden, "agent_suspended", ErrAgentSuspended
	}
	if rec.ExpiresAt != nil && !time.Now().UTC().Before(*rec.ExpiresAt) {
		return AgentContext{}, http.StatusUnauthorized, "agent_token_expired", ErrAgentTokenExpired
	}

	rawPrincipal := strings.TrimSpace(r.Header.Get("X-Zel-Principal-Id"))
	rawScopes := strings.TrimSpace(r.Header.Get("X-Zel-Delegated-Scopes"))
	if rawPrincipal == "" && rawScopes != "" {
		return AgentContext{}, http.StatusBadRequest, "invalid_request", errors.New("X-Zel-Delegated-Scopes requires X-Zel-Principal-Id")
	}

	var principal *string
	var delegated []string
	if rawPrincipal != "" {
		principal = &rawPrincipal
		delegated, err = auth.ResolveDelegatedScopes(ctx, rec.WorkspaceID, rec.AgentID, rawPrincipal)
		if err != nil {
			if errors.Is(err, ErrAgentDelegationNotGranted) {
				return AgentContext{}, http.StatusForbidden, "delegation_not_granted", ErrAgentDelegationNotGranted
			}
			return AgentContext{}, http.StatusInternalServerError, "internal_error", err
		}
		if rawScopes != "" {
			delegated = policy.ComputeEffectiveScopes(delegated, principal, parseDelegatedScopeHeader(rawScopes))
		}
	}

	if err := auth.TouchAgentCredential(ctx, rec.CredentialID); err != nil {
		if errors.Is(err, ErrAgentTokenRevoked) {
			return AgentContext{}, http.StatusUnauthorized, "agent_revoked", ErrAgentTokenRevoked
		}
		return AgentContext{}, http.StatusInternalServerError, "internal_error", err
	}

	return AgentContext{
		WorkspaceID:           rec.WorkspaceID,
		WorkspaceQuotas:       rec.WorkspaceQuotas,
		AgentID:               rec.AgentID,
		AgentName:             rec.AgentName,
		CredentialID:          rec.CredentialID,
		AllowedApplicationIDs: append([]string(nil), rec.AllowedApplicationIDs...),
		AgentScopes:           append([]string(nil), rec.AgentScopes...),
		PrincipalID:           principal,
		DelegatedScopes:       delegated,
		EffectiveScopes:       policy.ComputeEffectiveScopes(rec.AgentScopes, principal, delegated),
	}, http.StatusOK, "", nil
}

// AgentOrDeveloperAuth routes agent tokens through agent authentication and
// sends all other bearer tokens through the existing developer middleware.
func AgentOrDeveloperAuth(agentAuth AgentAuthenticator, devMiddleware func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := extractBearerToken(r.Header.Get("Authorization"))
			if strings.HasPrefix(token, AgentTokenPrefix) {
				ac, status, code, err := AuthenticateAgentRequest(r.Context(), agentAuth, r)
				if err != nil {
					message := "agent authentication failed"
					switch code {
					case "unauthenticated":
						message = "invalid or unrecognized agent token"
					case "agent_revoked":
						message = "agent credential or client has been revoked"
					case "agent_token_expired":
						message = "agent credential has expired"
					case "agent_suspended":
						message = "agent client is suspended"
					case "delegation_not_granted":
						message = "agent is not authorized to act for this principal"
					case "invalid_request":
						message = err.Error()
					}
					writeMiddlewareError(w, r, status, code, message)
					return
				}
				ctx := WithAgent(r.Context(), ac)
				ctx = controlplane.WithTenant(ctx, controlplane.TenantContext{
					WorkspaceID: ac.WorkspaceID,
					Workspace:   controlplane.Workspace{ID: ac.WorkspaceID},
					Quotas:      ac.WorkspaceQuotas,
				})
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			if devMiddleware != nil {
				devMiddleware(next).ServeHTTP(w, r)
				return
			}
			writeMiddlewareError(w, r, http.StatusUnauthorized, "unauthorized", "developer authentication is unavailable")
		})
	}
}

func parseDelegatedScopeHeader(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
