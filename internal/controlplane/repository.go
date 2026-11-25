package controlplane

import "context"

type Repository interface {
	// Atomic Tenant Onboarding & Offboarding
	OnboardDeveloper(ctx context.Context, dev Developer, ws Workspace, member WorkspaceMember, key APIKey) error
	DeleteWorkspaceCascade(ctx context.Context, workspaceID string) error

	// Identity, Workspace & Auth Lookups
	GetDeveloperByID(ctx context.Context, devID string) (Developer, error)
	GetWorkspaceByID(ctx context.Context, workspaceID string) (Workspace, error)
	GetWorkspaceBySlug(ctx context.Context, slug string) (Workspace, error)
	GetAPIKeyByHash(ctx context.Context, keyHash string) (APIKey, error)
	GetMembership(ctx context.Context, workspaceID, developerID string) (WorkspaceMember, error)

	// Tenant-Scoped Application CRUD & Quota Counting
	CreateApplication(ctx context.Context, app Application) error
	GetApplication(ctx context.Context, workspaceID, appID string) (Application, error)
	ListApplication(ctx context.Context, workspaceID string) ([]Application, error)
	CountApplication(ctx context.Context, workspaceID string) (int, error)
	UpdateApplication(ctx context.Context, app Application) error
	DeleteApplication(ctx context.Context, workspaceID, appID string) error
}
