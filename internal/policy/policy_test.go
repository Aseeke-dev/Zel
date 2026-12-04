package policy_test

import (
	"context"
	"errors"
	"testing"

	"zel/internal/capability"
	"zel/internal/policy"
)

type stubAuthorizer struct {
	role   string
	scopes []string
	err    error
}

func (s *stubAuthorizer) ResolveActorAuth(context.Context, policy.ActorContext) (string, []string, error) {
	return s.role, s.scopes, s.err
}

func TestPolicyEngineFailClosedOrderAndHITLConfirmation(t *testing.T) {
	ctx := context.Background()

	revoked := policy.NewEngineWithAuthorizer(&stubAuthorizer{err: policy.ErrActorRevoked})
	res, err := revoked.Evaluate(ctx, policy.ActorContext{
		WorkspaceID: "ws_1",
		ActorType:   "agent",
		ActorID:     "agt_revoked",
	}, policy.TargetContext{
		AppStatus:  "published",
		Mode:       "live",
		Capability: capability.CanonicalCapability{Name: "search_hotels", Enabled: true},
	})
	if !errors.Is(err, policy.ErrActorRevoked) || res.Decision != policy.DecisionDeny {
		t.Fatalf("expected revoked deny, got res=%+v err=%v", res, err)
	}

	scoped := policy.NewEngineWithAuthorizer(&stubAuthorizer{
		role:   "viewer",
		scopes: []string{"hotels:read"},
	})
	res, err = scoped.Evaluate(ctx, policy.ActorContext{
		WorkspaceID: "ws_1",
		ActorType:   "agent",
		ActorID:     "agt_reader",
	}, policy.TargetContext{
		AppStatus: "published",
		Mode:      "live",
		Capability: capability.CanonicalCapability{
			Name:                 "issue_refund",
			Enabled:              true,
			RequiredPermissions:  []string{"payments:refund"},
			ConfirmationRequired: true,
		},
	})
	if !errors.Is(err, policy.ErrInsufficientScope) || res.Decision != policy.DecisionDeny {
		t.Fatalf("expected insufficient scope deny, got res=%+v err=%v", res, err)
	}

	authorized := policy.NewEngineWithAuthorizer(&stubAuthorizer{
		role:   "maintainer",
		scopes: []string{"payments:*"},
	})
	target := policy.TargetContext{
		AppStatus: "published",
		Mode:      "live",
		Capability: capability.CanonicalCapability{
			Name:                 "issue_refund",
			Enabled:              true,
			RequiredPermissions:  []string{"payments:refund"},
			ConfirmationRequired: true,
		},
	}
	res, err = authorized.Evaluate(ctx, policy.ActorContext{
		WorkspaceID: "ws_1",
		ActorType:   "developer",
		ActorID:     "dev_1",
	}, target)
	if err != nil || res.Decision != policy.DecisionConfirmationRequired {
		t.Fatalf("expected confirmation required, got res=%+v err=%v", res, err)
	}
	if !policy.VerifyConfirmationTokenHash(res.ConfirmationToken, res.ConfirmationTokenHash) {
		t.Fatal("confirmation token hash did not verify")
	}

	target.HasValidConfirm = true
	res, err = authorized.Evaluate(ctx, policy.ActorContext{
		WorkspaceID: "ws_1",
		ActorType:   "developer",
		ActorID:     "dev_1",
	}, target)
	if err != nil || res.Decision != policy.DecisionAllow {
		t.Fatalf("expected allow after confirmation, got res=%+v err=%v", res, err)
	}

	viewer := policy.NewEngineWithAuthorizer(&stubAuthorizer{role: "viewer", scopes: []string{"*"}})
	_, err = viewer.Evaluate(ctx, policy.ActorContext{
		WorkspaceID: "ws_1",
		ActorType:   "developer",
		ActorID:     "dev_viewer",
	}, policy.TargetContext{
		AppStatus:  "draft",
		Mode:       "test",
		Capability: capability.CanonicalCapability{Name: "draft_op", Enabled: false},
	})
	if !errors.Is(err, policy.ErrInsufficientRole) {
		t.Fatalf("expected insufficient role in test mode, got %v", err)
	}
}

func TestAPIKeyScopesCannotBeExpandedByCallerContext(t *testing.T) {
	engine := policy.NewEngineWithAuthorizer(&stubAuthorizer{
		role:   "owner",
		scopes: []string{"orders:read"},
	})
	actor := policy.ActorContext{
		WorkspaceID:   "ws_1",
		ActorType:     "developer",
		ActorID:       "dev_1",
		APIKeyID:      "key_1",
		Role:          "owner",
		GrantedScopes: []string{"*"},
	}

	target := policy.TargetContext{
		AppStatus: "published",
		Mode:      "live",
		Capability: capability.CanonicalCapability{
			Name:                "read_order",
			Enabled:             true,
			RequiredPermissions: []string{"orders:read"},
		},
	}
	if _, err := engine.Evaluate(context.Background(), actor, target); err != nil {
		t.Fatalf("API key's granted scope should allow the operation: %v", err)
	}

	target.Capability.RequiredPermissions = []string{"orders:write"}
	if _, err := engine.Evaluate(context.Background(), actor, target); !errors.Is(err, policy.ErrInsufficientScope) {
		t.Fatalf("caller context must not expand API-key scopes, got %v", err)
	}
}
