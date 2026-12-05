package policy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"zel/internal/capability"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const DefaultConfirmationTTL = 15 * time.Minute

var (
	ErrActorRevoked                  = errors.New("policy: actor or api key has been revoked")
	ErrActorNotMember                = errors.New("policy: actor is not an active member of workspace")
	ErrInsufficientRole              = errors.New("policy: owner or maintainer role required for test execution")
	ErrInsufficientScope             = errors.New("policy: missing required capability permission")
	ErrApplicationNotAllowed         = errors.New("policy: application is not published")
	ErrApplicationNotAllowedForAgent = errors.New("policy: agent is not authorized to access target application")
	ErrCapabilityDisabled            = errors.New("policy: capability is disabled")
	ErrInvalidConfirmation           = errors.New("policy: invalid, expired, or already-used confirmation token")
)

type Decision string

const (
	DecisionAllow                Decision = "allow"
	DecisionDeny                 Decision = "deny"
	DecisionConfirmationRequired Decision = "confirmation_required"
)

type ActorContext struct {
	WorkspaceID           string
	ApplicationID         string
	ActorType             string
	ActorID               string
	APIKeyID              string
	PrincipalID           *string
	Role                  string
	AllowedApplicationIDs []string
	GrantedScopes         []string
	DelegatedScopes       []string
}

type TargetContext struct {
	ApplicationID   string
	ApplicationName string
	ApplicationSlug string
	AppStatus       string
	Mode            string
	Capability      capability.CanonicalCapability
	HasValidConfirm bool
}

type EvaluationResult struct {
	Decision              Decision
	Reason                string
	GrantedScopes         []string
	EffectiveRateLimitRPM *int
	ConfirmationToken     string
	ConfirmationTokenHash string
	ConfirmationExpiresAt *time.Time
}

type ActorAuthorizer interface {
	ResolveActorAuth(ctx context.Context, actor ActorContext) (role string, scopes []string, err error)
}

type Engine struct {
	authorizer ActorAuthorizer
	rules      RuleProvider
	confirmTTL time.Duration
}

func NewEngine(pool *pgxpool.Pool) *Engine {
	var auth ActorAuthorizer
	var rules RuleProvider
	if pool != nil {
		auth = &pgActorAuthorizer{pool: pool}
		rules = NewPGRuleProvider(pool)
	}
	return &Engine{
		authorizer: auth,
		rules:      rules,
		confirmTTL: DefaultConfirmationTTL,
	}
}

func NewEngineWithProviders(auth ActorAuthorizer, rules RuleProvider) *Engine {
	return &Engine{
		authorizer: auth,
		rules:      rules,
		confirmTTL: DefaultConfirmationTTL,
	}
}

// NewEngineWithAuthorizer preserves the policy package test constructor while
// running without governance rules.
func NewEngineWithAuthorizer(auth ActorAuthorizer) *Engine {
	return &Engine{
		authorizer: auth,
		confirmTTL: DefaultConfirmationTTL,
	}
}

func (e *Engine) Evaluate(ctx context.Context, actor ActorContext, target TargetContext) (EvaluationResult, error) {
	if strings.TrimSpace(actor.WorkspaceID) == "" || strings.TrimSpace(actor.ActorID) == "" {
		return EvaluationResult{Decision: DecisionDeny, Reason: "missing workspace or actor identity"}, ErrActorNotMember
	}
	role := strings.ToLower(strings.TrimSpace(actor.Role))
	scopes := actor.GrantedScopes
	if e.authorizer != nil {
		dbRole, dbScopes, err := e.authorizer.ResolveActorAuth(ctx, actor)
		if err != nil {
			return EvaluationResult{Decision: DecisionDeny, Reason: err.Error()}, err
		}
		if role == "" {
			role = strings.ToLower(strings.TrimSpace(dbRole))
		}
		if actor.APIKeyID != "" {
			scopes = dbScopes
		} else if scopes == nil {
			scopes = dbScopes
		}
	}
	if actor.ActorType == "agent" {
		if !IsApplicationAllowed(actor.AllowedApplicationIDs, target.ApplicationID) {
			return EvaluationResult{
				Decision: DecisionDeny,
				Reason:   fmt.Sprintf("agent %s is not permitted to access application %s", actor.ActorID, target.ApplicationID),
			}, ErrApplicationNotAllowedForAgent
		}
		scopes = ComputeEffectiveScopes(scopes, actor.PrincipalID, actor.DelegatedScopes)
	}
	mode := strings.ToLower(strings.TrimSpace(target.Mode))
	if mode == "" {
		mode = "live"
	}
	if mode == "test" {
		if actor.ActorType == "agent" {
			return EvaluationResult{Decision: DecisionDeny, Reason: "agent clients cannot run pre-publish test executions"}, ErrInsufficientRole
		}
		if role != "owner" && role != "maintainer" {
			return EvaluationResult{Decision: DecisionDeny, Reason: "only application owners or maintainers can run pre-publish test executions"}, ErrInsufficientRole
		}
	} else {
		if target.AppStatus != "published" {
			return EvaluationResult{Decision: DecisionDeny, Reason: "application is not published"}, ErrApplicationNotAllowed
		}
		if !target.Capability.Enabled {
			return EvaluationResult{Decision: DecisionDeny, Reason: "capability is disabled"}, ErrCapabilityDisabled
		}
	}
	effectiveScopes := scopes
	var govOutcome GovernanceOutcome
	if e.rules != nil {
		activeRules, err := e.rules.ListActiveRules(ctx, actor.WorkspaceID)
		if err != nil {
			return EvaluationResult{Decision: DecisionDeny, Reason: "failed to load governance policies"}, err
		}
		govOutcome, err = EvaluateGovernanceRules(activeRules, actor, target)
		if err != nil {
			return EvaluationResult{Decision: DecisionDeny, Reason: err.Error()}, err
		}
		if govOutcome.HasScopeRestriction {
			dummyPrincipal := "policy_scope_filter"
			effectiveScopes = ComputeEffectiveScopes(effectiveScopes, &dummyPrincipal, govOutcome.NarrowedScopes)
		}
	}

	// Per-capability required_permissions check using effectiveScopes.
	if len(target.Capability.RequiredPermissions) > 0 {
		for _, reqPerm := range target.Capability.RequiredPermissions {
			if !hasPermission(effectiveScopes, reqPerm) {
				reason := fmt.Sprintf("missing required permission %q", reqPerm)
				return EvaluationResult{
					Decision:      DecisionDeny,
					Reason:        reason,
					GrantedScopes: effectiveScopes,
				}, fmt.Errorf("%w: %s", ErrInsufficientScope, reqPerm)
			}
		}
	}

	// HITL confirmation gate (triggered by capability flag OR matching governance policy).
	requiresConfirm := target.Capability.ConfirmationRequired || govOutcome.ForceConfirmation
	if requiresConfirm && !target.HasValidConfirm {
		plainToken, tokenHash, err := GenerateConfirmationToken()
		if err != nil {
			return EvaluationResult{}, err
		}
		expiresAt := time.Now().UTC().Add(e.confirmTTL)
		return EvaluationResult{
			Decision:              DecisionConfirmationRequired,
			Reason:                fmt.Sprintf("capability %q requires explicit confirmation before execution", target.Capability.Name),
			GrantedScopes:         effectiveScopes,
			EffectiveRateLimitRPM: govOutcome.RateLimitRPM,
			ConfirmationToken:     plainToken,
			ConfirmationTokenHash: tokenHash,
			ConfirmationExpiresAt: &expiresAt,
		}, nil
	}

	return EvaluationResult{
		Decision:              DecisionAllow,
		Reason:                "authorized",
		GrantedScopes:         effectiveScopes,
		EffectiveRateLimitRPM: govOutcome.RateLimitRPM,
	}, nil
}

func GenerateConfirmationToken() (string, string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate confirmation token: %w", err)
	}
	plain := "conf_" + hex.EncodeToString(buf)
	return plain, HashConfirmationToken(plain), nil
}

func HashConfirmationToken(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}

func VerifyConfirmationTokenHash(plain, expected string) bool {
	if strings.TrimSpace(plain) == "" || strings.TrimSpace(expected) == "" {
		return false
	}
	actual := HashConfirmationToken(plain)
	return subtle.ConstantTimeCompare([]byte(actual), []byte(strings.TrimSpace(expected))) == 1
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

type pgActorAuthorizer struct{ pool *pgxpool.Pool }

func (p *pgActorAuthorizer) ResolveActorAuth(ctx context.Context, actor ActorContext) (string, []string, error) {
	var role string
	var scopes []string
	if actor.APIKeyID != "" {
		var revokedAt *time.Time
		var scopesRaw []byte
		err := p.pool.QueryRow(ctx, `SELECT revoked_at, scopes FROM api_keys WHERE workspace_id=$1 AND id=$2`, actor.WorkspaceID, actor.APIKeyID).Scan(&revokedAt, &scopesRaw)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return "", nil, ErrActorNotMember
			}
			return "", nil, fmt.Errorf("lookup api key auth: %w", err)
		}
		if revokedAt != nil {
			return "", nil, ErrActorRevoked
		}
		if len(scopesRaw) > 0 {
			_ = json.Unmarshal(scopesRaw, &scopes)
		}
	}
	if actor.ActorType == "developer" {
		err := p.pool.QueryRow(ctx, `SELECT role FROM workspace_members WHERE workspace_id=$1 AND developer_id=$2`, actor.WorkspaceID, actor.ActorID).Scan(&role)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return "", nil, ErrActorNotMember
			}
			return "", nil, fmt.Errorf("lookup workspace membership: %w", err)
		}
		if actor.ApplicationID != "" {
			var appRole string
			if err := p.pool.QueryRow(ctx, `SELECT role FROM application_members WHERE workspace_id=$1 AND application_id=$2 AND developer_id=$3`, actor.WorkspaceID, actor.ApplicationID, actor.ActorID).Scan(&appRole); err == nil && appRole != "" {
				role = appRole
			}
		}
		if actor.APIKeyID == "" && len(scopes) == 0 && (role == "owner" || role == "maintainer") {
			scopes = []string{"*"}
		}
	}
	return role, scopes, nil
}
