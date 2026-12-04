package controlplane

import (
	"context"
)

type contextKey string

const tenantContextKey contextKey = "zel_tenant_context"

type TenantContext struct {
	DeveloperID   string
	WorkspaceID   string
	Developer     Developer
	Workspace     Workspace
	Role          WorkspaceRole
	Quotas        TenantQuotas
	APIKeyID      string
	GrantedScopes []string
}

func WithTenant(ctx context.Context, tc TenantContext) context.Context {
	return context.WithValue(ctx, tenantContextKey, tc)
}

func TenantFromContext(ctx context.Context) (TenantContext, bool) {
	tc, ok := ctx.Value(tenantContextKey).(TenantContext)
	return tc, ok
}
