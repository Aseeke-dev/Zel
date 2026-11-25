package controlplane

import (
	"context"
)

type contextKey string

const tenantContextKey contextKey = "zel_tenant_contex"

type TenantContex struct {
	DeveloperID string
	WorkspaceID string
	Role        MemberRole
	Quotas      TenantQuotas
}

func WithTenant(ctx context.Context, tc TenantContex) context.Context {
	return context.WithValue(ctx, tenantContextKey, tc)
}

func TenantFromContext(ctx context.Context) (TenantContex, bool) {
	tc, ok := ctx.Value(tenantContextKey).(TenantContex)
	return tc, ok
}
