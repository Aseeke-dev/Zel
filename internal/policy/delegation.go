package policy

import "strings"

// DelegationContext contains agent ceilings and an optional server-resolved
// principal grant used to derive invocation permissions.
type DelegationContext struct {
	AllowedApplicationIDs []string
	AgentScopes           []string
	PrincipalID           *string
	DelegatedScopes       []string
}

// IsApplicationAllowed checks an agent's application allowlist. An empty
// allowlist permits all applications in the authenticated workspace.
func IsApplicationAllowed(allowedAppIDs []string, applicationID string) bool {
	if len(allowedAppIDs) == 0 {
		return true
	}
	target := strings.TrimSpace(applicationID)
	if target == "" {
		return false
	}
	for _, allowed := range allowedAppIDs {
		allowed = strings.TrimSpace(allowed)
		if allowed == "*" || allowed == target {
			return true
		}
	}
	return false
}

// ComputeEffectiveScopes returns the agent ceiling for autonomous requests and
// the strict scope intersection for requests delegated to a principal.
func ComputeEffectiveScopes(agentScopes []string, principalID *string, delegatedScopes []string) []string {
	agent := normalizeScopes(agentScopes)
	if principalID == nil {
		return agent
	}
	delegated := normalizeScopes(delegatedScopes)
	if len(agent) == 0 || len(delegated) == 0 {
		return []string{}
	}

	var result []string
	seen := make(map[string]struct{})
	for _, agentScope := range agent {
		for _, delegatedScope := range delegated {
			if narrower, ok := intersectSingleScope(agentScope, delegatedScope); ok {
				if _, exists := seen[narrower]; !exists {
					seen[narrower] = struct{}{}
					result = append(result, narrower)
				}
			}
		}
	}
	if result == nil {
		return []string{}
	}
	return result
}

func intersectSingleScope(a, b string) (string, bool) {
	if a == "*" {
		return b, true
	}
	if b == "*" || a == b {
		return a, true
	}
	if strings.HasSuffix(a, ":*") && strings.HasPrefix(b, strings.TrimSuffix(a, "*")) {
		return b, true
	}
	if strings.HasSuffix(b, ":*") && strings.HasPrefix(a, strings.TrimSuffix(b, "*")) {
		return a, true
	}
	return "", false
}

func normalizeScopes(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, scope := range raw {
		scope = strings.TrimSpace(scope)
		if scope == "" {
			continue
		}
		if _, exists := seen[scope]; exists {
			continue
		}
		seen[scope] = struct{}{}
		out = append(out, scope)
	}
	return out
}
