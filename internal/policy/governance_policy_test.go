package policy_test

import (
	"context"
	"errors"
	"testing"

	"zel/internal/capability"
	"zel/internal/policy"
)

type stubRuleProvider struct {
	rules []policy.Rule
}

func (s *stubRuleProvider) ListActiveRules(_ context.Context, _ string) ([]policy.Rule, error) {
	return s.rules, nil
}

func TestGovernancePolicies_DenyPrecedenceAllowlistAndEscalation(t *testing.T) {
	ctx := context.Background()
	agentID := "agt_concierge_1"
	appID := "app_hotels"
	capRefundID := "cap_refund"
	capBookID := "cap_book"
	rpm30 := 30

	rules := &stubRuleProvider{
		rules: []policy.Rule{
			// 1. Broad allow policy granting agent access to `app_hotels` with 30 RPM and forced confirmation.
			{
				ID:                  "pol_allow_hotels",
				WorkspaceID:         "ws_1",
				Name:                "Allow Hotels App",
				ScopeType:           policy.ScopeApplication,
				TargetID:            &appID,
				AgentID:             &agentID,
				Effect:              policy.EffectAllow,
				AllowedScopes:       []string{"hotels:book", "hotels:refund"},
				RequireConfirmation: true,
				RateLimitRPM:        &rpm30,
				Enabled:             true,
			},
			// 2. Explicit deny policy blocking `cap_refund` for the same agent.
			{
				ID:          "pol_deny_refund",
				WorkspaceID: "ws_1",
				Name:        "Block Refunds for Concierge",
				ScopeType:   policy.ScopeCapability,
				TargetID:    &capRefundID,
				AgentID:     &agentID,
				Effect:      policy.EffectDeny,
				Enabled:     true,
			},
		},
	}

	engine := policy.NewEngineWithProviders(nil, rules)

	// A. Explicit deny overrides the broader allow rule.
	resDeny, err := engine.Evaluate(ctx, policy.ActorContext{
		WorkspaceID:   "ws_1",
		ApplicationID: appID,
		ActorType:     "agent",
		ActorID:       agentID,
		GrantedScopes: []string{"*"},
	}, policy.TargetContext{
		ApplicationID: appID,
		AppStatus:     "published",
		Mode:          "live",
		Capability: capability.CanonicalCapability{
			ID:      capRefundID,
			Name:    "refund_booking",
			Enabled: true,
		},
	})
	if !errors.Is(err, policy.ErrExplicitPolicyDeny) || resDeny.Decision != policy.DecisionDeny {
		t.Fatalf("expected ErrExplicitPolicyDeny, got res=%+v err=%v", resDeny, err)
	}

	// B. Allowed capability inherits policy-forced confirmation and 30 RPM override.
	resConfirm, err := engine.Evaluate(ctx, policy.ActorContext{
		WorkspaceID:   "ws_1",
		ApplicationID: appID,
		ActorType:     "agent",
		ActorID:       agentID,
		GrantedScopes: []string{"*"},
	}, policy.TargetContext{
		ApplicationID: appID,
		AppStatus:     "published",
		Mode:          "live",
		Capability: capability.CanonicalCapability{
			ID:                   capBookID,
			Name:                 "book_room",
			Enabled:              true,
			RequiredPermissions:  []string{"hotels:book"},
			ConfirmationRequired: false, // Escalated to true by pol_allow_hotels!
		},
	})
	if err != nil {
		t.Fatalf("unexpected error evaluating allowed capability: %v", err)
	}
	if resConfirm.Decision != policy.DecisionConfirmationRequired {
		t.Fatalf("expected policy-forced DecisionConfirmationRequired, got %q", resConfirm.Decision)
	}
	if resConfirm.EffectiveRateLimitRPM == nil || *resConfirm.EffectiveRateLimitRPM != 30 {
		t.Fatalf("expected EffectiveRateLimitRPM=30, got %v", resConfirm.EffectiveRateLimitRPM)
	}

	// C. Unlisted application is rejected when explicit agent allowlist policies exist.
	_, err = engine.Evaluate(ctx, policy.ActorContext{
		WorkspaceID:   "ws_1",
		ApplicationID: "app_other",
		ActorType:     "agent",
		ActorID:       agentID,
		GrantedScopes: []string{"*"},
	}, policy.TargetContext{
		ApplicationID: "app_other",
		AppStatus:     "published",
		Mode:          "live",
		Capability: capability.CanonicalCapability{
			ID:      "cap_other",
			Name:    "list_items",
			Enabled: true,
		},
	})
	if !errors.Is(err, policy.ErrNoMatchingAllowPolicy) {
		t.Fatalf("expected ErrNoMatchingAllowPolicy for non-allowlisted app, got %v", err)
	}
}

func TestRiskGuardrails_DefaultLockoutAndOwnerOnlyOverride(t *testing.T) {
	// 1. High-risk capability defaults to enabled=false and confirmation_required=true during import.
	capHigh := capability.CanonicalCapability{
		Name:                 "delete_tenant_data",
		RiskLevel:            "critical",
		Enabled:              true,
		ConfirmationRequired: false,
	}
	policy.ApplyRiskGuardrails(&capHigh)
	if capHigh.Enabled || !capHigh.ConfirmationRequired {
		t.Fatalf("expected critical capability to default to enabled=false, confirmation_required=true, got %+v", capHigh)
	}

	// 2. Maintainer cannot enable a high-risk capability or waive confirmation.
	enableTrue := true
	confirmFalse := false
	if err := policy.ValidateRiskGuardrailChange("maintainer", "high", &enableTrue, nil); !errors.Is(err, policy.ErrOwnerRequiredForHighRisk) {
		t.Fatalf("expected ErrOwnerRequiredForHighRisk when maintainer enables high-risk cap, got %v", err)
	}
	if err := policy.ValidateRiskGuardrailChange("maintainer", "critical", nil, &confirmFalse); !errors.Is(err, policy.ErrOwnerRequiredForHighRisk) {
		t.Fatalf("expected ErrOwnerRequiredForHighRisk when maintainer waives confirmation, got %v", err)
	}

	// 3. Workspace owner is permitted to enable and configure high-risk capabilities.
	if err := policy.ValidateRiskGuardrailChange("owner", "high", &enableTrue, &confirmFalse); err != nil {
		t.Fatalf("expected owner to be permitted to configure high-risk capability, got %v", err)
	}
}
