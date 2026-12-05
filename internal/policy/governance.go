package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"zel/internal/capability"
)

var (
	ErrExplicitPolicyDeny       = errors.New("policy: execution blocked by explicit deny policy")
	ErrNoMatchingAllowPolicy    = errors.New("policy: no matching allow policy permits this invocation")
	ErrOwnerRequiredForHighRisk = errors.New("policy: workspace owner role is required to enable or waive confirmation on high/critical risk capabilities")
)

type ScopeType string

const (
	ScopeWorkspace   ScopeType = "workspace"
	ScopeApplication ScopeType = "application"
	ScopeCapability  ScopeType = "capability"
	ScopeAgent       ScopeType = "agent"
)

type Effect string

const (
	EffectAllow Effect = "allow"
	EffectDeny  Effect = "deny"
)

// Rule models a single row from the `policies` table.
type Rule struct {
	ID                  string    `json:"id"`
	WorkspaceID         string    `json:"workspace_id"`
	Name                string    `json:"name"`
	ScopeType           ScopeType `json:"scope_type"`
	TargetID            *string   `json:"target_id,omitempty"`
	AgentID             *string   `json:"agent_id,omitempty"`
	Effect              Effect    `json:"effect"`
	AllowedScopes       []string  `json:"allowed_scopes"`
	RequireConfirmation bool      `json:"require_confirmation"`
	RateLimitRPM        *int      `json:"rate_limit_rpm,omitempty"`
	Enabled             bool      `json:"enabled"`
	CreatedBy           string    `json:"created_by"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// RuleProvider loads active governance rules for a workspace.
type RuleProvider interface {
	ListActiveRules(ctx context.Context, workspaceID string) ([]Rule, error)
}

// PGRuleProvider queries enabled governance rules from PostgreSQL.
type PGRuleProvider struct {
	pool *pgxpool.Pool
}

func NewPGRuleProvider(pool *pgxpool.Pool) *PGRuleProvider {
	return &PGRuleProvider{pool: pool}
}

func (p *PGRuleProvider) ListActiveRules(ctx context.Context, workspaceID string) ([]Rule, error) {
	if p == nil || p.pool == nil {
		return nil, nil
	}
	rows, err := p.pool.Query(ctx, `
		SELECT
			id, workspace_id, name, scope_type, target_id, agent_id,
			effect, allowed_scopes, require_confirmation, rate_limit_rpm,
			enabled, created_by, created_at, updated_at
		FROM policies
		WHERE workspace_id = $1 AND enabled = TRUE
		ORDER BY created_at ASC
	`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("load active governance policies: %w", err)
	}
	defer rows.Close()

	var out []Rule
	for rows.Next() {
		var (
			r         Rule
			scopeStr  string
			effectStr string
			scopesRaw []byte
		)
		if err := rows.Scan(
			&r.ID, &r.WorkspaceID, &r.Name, &scopeStr, &r.TargetID, &r.AgentID,
			&effectStr, &scopesRaw, &r.RequireConfirmation, &r.RateLimitRPM,
			&r.Enabled, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan governance policy: %w", err)
		}
		r.ScopeType = ScopeType(scopeStr)
		r.Effect = Effect(effectStr)
		if len(scopesRaw) > 0 {
			_ = json.Unmarshal(scopesRaw, &r.AllowedScopes)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GovernanceOutcome aggregates the effect of all matching governance rules.
type GovernanceOutcome struct {
	MatchedAllowRules   int
	NarrowedScopes      []string
	HasScopeRestriction bool
	ForceConfirmation   bool
	RateLimitRPM        *int
}

// EvaluateGovernanceRules evaluates matching policies with strict precedence:
//  1. Any matching enabled `deny` rule immediately blocks execution (`ErrExplicitPolicyDeny`).
//  2. If any enabled `allow` rules target the invoking agent (or target app/capability),
//     at least one `allow` rule must match (`ErrNoMatchingAllowPolicy`).
//  3. Matching `allow` rules contribute narrowed `allowed_scopes`, `require_confirmation`,
//     and the most restrictive positive `rate_limit_rpm` override.
func EvaluateGovernanceRules(rules []Rule, actor ActorContext, target TargetContext) (GovernanceOutcome, error) {
	var (
		outcome           GovernanceOutcome
		scopedAllowExists bool
		matchedAllowRules []Rule
	)

	for _, r := range rules {
		if !r.Enabled {
			continue
		}

		// Track whether explicit `allow` allowlist policies exist for this agent or target resource.
		if r.Effect == EffectAllow && isAllowlistRuleForContext(r, actor, target) {
			scopedAllowExists = true
		}

		if !ruleMatches(r, actor, target) {
			continue
		}

		// 1. Explicit `deny` always wins regardless of insertion order.
		if r.Effect == EffectDeny {
			return GovernanceOutcome{}, fmt.Errorf("%w: blocked by policy %q (%s)", ErrExplicitPolicyDeny, r.Name, r.ID)
		}

		if r.Effect == EffectAllow {
			matchedAllowRules = append(matchedAllowRules, r)
		}
	}

	if scopedAllowExists && len(matchedAllowRules) == 0 {
		return GovernanceOutcome{}, fmt.Errorf("%w: agent %s is not allowlisted for this resource", ErrNoMatchingAllowPolicy, actor.ActorID)
	}

	outcome.MatchedAllowRules = len(matchedAllowRules)
	for _, r := range matchedAllowRules {
		if r.RequireConfirmation {
			outcome.ForceConfirmation = true
		}
		if r.RateLimitRPM != nil && *r.RateLimitRPM > 0 {
			if outcome.RateLimitRPM == nil || *r.RateLimitRPM < *outcome.RateLimitRPM {
				val := *r.RateLimitRPM
				outcome.RateLimitRPM = &val
			}
		}
		if len(r.AllowedScopes) > 0 {
			outcome.HasScopeRestriction = true
			outcome.NarrowedScopes = append(outcome.NarrowedScopes, r.AllowedScopes...)
		}
	}

	if outcome.HasScopeRestriction {
		outcome.NarrowedScopes = normalizeScopes(outcome.NarrowedScopes)
	}
	return outcome, nil
}

// ruleMatches reports whether `r` applies to the current (actor, target) tuple.
func ruleMatches(r Rule, actor ActorContext, target TargetContext) bool {
	// If the rule binds a specific agent_id, it only applies to that agent.
	if r.AgentID != nil && strings.TrimSpace(*r.AgentID) != "" {
		if actor.ActorType != "agent" || strings.TrimSpace(*r.AgentID) != strings.TrimSpace(actor.ActorID) {
			return false
		}
	}

	targetID := ""
	if r.TargetID != nil {
		targetID = strings.TrimSpace(*r.TargetID)
	}

	switch r.ScopeType {
	case ScopeWorkspace:
		return true
	case ScopeAgent:
		if actor.ActorType != "agent" {
			return false
		}
		// Match either r.AgentID or r.TargetID == actor.ActorID.
		if targetID != "" && targetID != strings.TrimSpace(actor.ActorID) {
			return false
		}
		return (r.AgentID != nil && strings.TrimSpace(*r.AgentID) != "") || targetID != ""
	case ScopeApplication:
		return targetID != "" && targetID == strings.TrimSpace(target.ApplicationID)
	case ScopeCapability:
		return targetID != "" && targetID == strings.TrimSpace(target.Capability.ID)
	default:
		return false
	}
}

// isAllowlistRuleForContext identifies whether `r` establishes an explicit allowlist
// governing this agent or target resource.
func isAllowlistRuleForContext(r Rule, actor ActorContext, target TargetContext) bool {
	if r.Effect != EffectAllow {
		return false
	}
	if actor.ActorType == "agent" && r.AgentID != nil && strings.TrimSpace(*r.AgentID) == strings.TrimSpace(actor.ActorID) {
		return true
	}
	targetID := ""
	if r.TargetID != nil {
		targetID = strings.TrimSpace(*r.TargetID)
	}
	if r.ScopeType == ScopeApplication && targetID == strings.TrimSpace(target.ApplicationID) && r.AgentID != nil {
		return true
	}
	if r.ScopeType == ScopeCapability && targetID == strings.TrimSpace(target.Capability.ID) && r.AgentID != nil {
		return true
	}
	return false
}

// IsHighOrCriticalRisk reports whether a capability risk level requires default lockout
// and workspace owner approval (PRD §10.4).
func IsHighOrCriticalRisk(riskLevel string) bool {
	switch strings.ToLower(strings.TrimSpace(riskLevel)) {
	case "high", "critical":
		return true
	default:
		return false
	}
}

// ApplyRiskGuardrails enforces PRD §10.4 safe defaults during OpenAPI/MCP capability import:
// capabilities classified as `high` or `critical` risk default to `enabled = false`
// and `confirmation_required = true`.
func ApplyRiskGuardrails(cap *capability.CanonicalCapability) {
	if cap == nil {
		return
	}
	if IsHighOrCriticalRisk(string(cap.RiskLevel)) {
		cap.Enabled = false
		cap.ConfirmationRequired = true
	}
}

// ValidateRiskGuardrailChange verifies that enabling a high/critical risk capability
// or disabling its confirmation_required flag is only performed by a workspace `owner`.
func ValidateRiskGuardrailChange(actorRole, riskLevel string, enableRequested *bool, confirmRequested *bool) error {
	if !IsHighOrCriticalRisk(riskLevel) {
		return nil
	}
	role := strings.ToLower(strings.TrimSpace(actorRole))
	if enableRequested != nil && *enableRequested && role != "owner" {
		return fmt.Errorf("%w: cannot enable %s-risk capability as %q", ErrOwnerRequiredForHighRisk, riskLevel, role)
	}
	if confirmRequested != nil && !*confirmRequested && role != "owner" {
		return fmt.Errorf("%w: cannot waive confirmation on %s-risk capability as %q", ErrOwnerRequiredForHighRisk, riskLevel, role)
	}
	return nil
}
