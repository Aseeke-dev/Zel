package policy_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"zel/internal/capability"
	"zel/internal/policy"
)

func TestComputeEffectiveScopesIntersectsAgentAndPrincipalGrants(t *testing.T) {
	principal := "dev_customer"
	emptyPrincipal := ""
	tests := []struct {
		name       string
		agent      []string
		principal  *string
		delegated  []string
		wantScopes []string
	}{
		{
			name:       "autonomous agent",
			agent:      []string{"hotels:read", " hotels:book ", "hotels:read"},
			wantScopes: []string{"hotels:read", "hotels:book"},
		},
		{
			name:       "agent wildcard narrowed by principal",
			agent:      []string{"hotels:*"},
			principal:  &principal,
			delegated:  []string{"hotels:read", "billing:refund"},
			wantScopes: []string{"hotels:read"},
		},
		{
			name:       "principal wildcard capped by agent",
			agent:      []string{"hotels:read"},
			principal:  &principal,
			delegated:  []string{"*"},
			wantScopes: []string{"hotels:read"},
		},
		{
			name:       "nested wildcard uses narrower scope",
			agent:      []string{"hotels:*"},
			principal:  &principal,
			delegated:  []string{"hotels:booking:*"},
			wantScopes: []string{"hotels:booking:*"},
		},
		{
			name:       "empty delegated grants fail closed",
			agent:      []string{"*"},
			principal:  &principal,
			wantScopes: []string{},
		},
		{
			name:       "empty principal identity does not become autonomous",
			agent:      []string{"*"},
			principal:  &emptyPrincipal,
			wantScopes: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := policy.ComputeEffectiveScopes(tt.agent, tt.principal, tt.delegated)
			if !reflect.DeepEqual(got, tt.wantScopes) {
				t.Fatalf("effective scopes = %v, want %v", got, tt.wantScopes)
			}
		})
	}
}

func TestAgentApplicationAllowlistAndDelegatedPermissions(t *testing.T) {
	engine := policy.NewEngine(nil)
	principal := "dev_customer"
	target := policy.TargetContext{
		ApplicationID: "app_hotels",
		AppStatus:     "published",
		Mode:          "live",
		Capability: capability.CanonicalCapability{
			Name:                "book_room",
			Enabled:             true,
			RequiredPermissions: []string{"hotels:book"},
		},
	}
	actor := policy.ActorContext{
		WorkspaceID:           "ws_test",
		ActorType:             "agent",
		ActorID:               "agt_concierge",
		AllowedApplicationIDs: []string{"app_hotels"},
		GrantedScopes:         []string{"hotels:read", "hotels:book"},
		PrincipalID:           &principal,
		DelegatedScopes:       []string{"hotels:read"},
	}

	res, err := engine.Evaluate(context.Background(), actor, target)
	if !errors.Is(err, policy.ErrInsufficientScope) || res.Decision != policy.DecisionDeny {
		t.Fatalf("expected delegated scope denial, got result=%+v err=%v", res, err)
	}
	if !reflect.DeepEqual(res.GrantedScopes, []string{"hotels:read"}) {
		t.Fatalf("evaluation returned scopes %v, want delegated intersection", res.GrantedScopes)
	}

	target.ApplicationID = "app_billing"
	_, err = engine.Evaluate(context.Background(), actor, target)
	if !errors.Is(err, policy.ErrApplicationNotAllowedForAgent) {
		t.Fatalf("expected application allowlist denial, got %v", err)
	}
}
