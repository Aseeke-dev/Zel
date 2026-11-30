package controlplane

import "context"

// Repository defines tenant-isolated persistence operations for the Control Plane.
type Repository interface {
	OnboardDeveloper(ctx context.Context, dev Developer, ws Workspace, member WorkspaceMember, key APIKey) error
	DeleteWorkspaceCascade(ctx context.Context, workspaceID string) error
	GetDeveloperByID(ctx context.Context, devID string) (Developer, error)
	GetWorkspaceByID(ctx context.Context, workspaceID string) (Workspace, error)
	GetWorkspaceBySlug(ctx context.Context, slug string) (Workspace, error)
	GetAPIKeyByHash(ctx context.Context, keyHash string) (APIKey, error)
	GetWorkspaceMembership(ctx context.Context, workspaceID, developerID string) (WorkspaceMember, error)

	CreateApplicationWithOwner(ctx context.Context, app Application, owner ApplicationMember) error
	GetApplication(ctx context.Context, workspaceID, developerID, appID string) (Application, error)
	ListApplications(ctx context.Context, workspaceID, developerID string, filter ApplicationFilter) ([]Application, error)
	CountApplications(ctx context.Context, workspaceID string) (int, error)
	UpdateApplication(ctx context.Context, workspaceID, developerID string, app Application) error
	DeleteApplication(ctx context.Context, workspaceID, developerID, appID string) error
	TransitionApplicationLifecycle(ctx context.Context, workspaceID, developerID, appID string, targetStatus AppStatus) (Application, error)

	AddApplicationMember(ctx context.Context, workspaceID, actorDeveloperID string, member ApplicationMember) error
	GetApplicationMembership(ctx context.Context, workspaceID, developerID, appID string) (ApplicationMember, error)
	ListApplicationMembers(ctx context.Context, workspaceID, developerID, appID string) ([]ApplicationMember, error)
	RemoveApplicationMember(ctx context.Context, workspaceID, actorDeveloperID, appID, targetDeveloperID string) error

	CreateApplicationVersion(ctx context.Context, workspaceID, developerID string, version ApplicationVersion) (ApplicationVersion, error)
	GetApplicationVersion(ctx context.Context, workspaceID, developerID, appID, versionID string) (ApplicationVersion, error)
	GetLatestApplicationVersion(ctx context.Context, workspaceID, developerID, appID string) (ApplicationVersion, error)
	ListApplicationVersions(ctx context.Context, workspaceID, developerID, appID string) ([]ApplicationVersion, error)
}
