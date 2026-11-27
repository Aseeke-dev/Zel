package controlplane

import "context"

// Repository defines the persistence contract for Zel's control plane.
// Every application-scoped method requires both workspaceID and developerID so
// tenant isolation and application membership are enforced at the data layer.
type Repository interface {
	// Atomic Tenant Onboarding & Offboarding
	OnboardDeveloper(ctx context.Context, dev Developer, ws Workspace, member WorkspaceMember, key APIKey) error
	DeleteWorkspaceCascade(ctx context.Context, workspaceID string) error

	// Identity, Workspace & Auth Lookups
	GetDeveloperByID(ctx context.Context, devID string) (Developer, error)
	GetWorkspaceByID(ctx context.Context, workspaceID string) (Workspace, error)
	GetWorkspaceBySlug(ctx context.Context, slug string) (Workspace, error)
	GetAPIKeyByHash(ctx context.Context, keyHash string) (APIKey, error)
	GetWorkspaceMembership(ctx context.Context, workspaceID, developerID string) (WorkspaceMember, error)

	// Transactional Application CRUD & Membership-Enforced Queries
	CreateApplicationWithOwner(ctx context.Context, app Application, owner ApplicationMember) error
	GetApplication(ctx context.Context, workspaceID, developerID, appID string) (Application, error)
	ListApplications(ctx context.Context, workspaceID, developerID string, filter ApplicationFilter) ([]Application, error)
	CountApplications(ctx context.Context, workspaceID string) (int, error)
	UpdateApplication(ctx context.Context, workspaceID, developerID string, app Application) error
	DeleteApplication(ctx context.Context, workspaceID, developerID, appID string) error
	TransitionApplicationLifecycle(ctx context.Context, workspaceID, developerID, appID string, targetStatus AppStatus) (Application, error)

	// Application Ownership & Membership Management
	AddApplicationMember(ctx context.Context, workspaceID, actorDeveloperID string, member ApplicationMember) error
	GetApplicationMembership(ctx context.Context, workspaceID, developerID, appID string) (ApplicationMember, error)
	ListApplicationMembers(ctx context.Context, workspaceID, developerID, appID string) ([]ApplicationMember, error)
	RemoveApplicationMember(ctx context.Context, workspaceID, actorDeveloperID, appID, targetDeveloperID string) error

	// Atomic Descriptor Registration & Immutable Application Version History
	RegisterDescriptor(ctx context.Context, workspaceID, developerID string, version ApplicationVersion, components []ApplicationComponent) (ApplicationVersion, Application, error)
	CreateApplicationVersion(ctx context.Context, workspaceID, developerID string, version ApplicationVersion) (ApplicationVersion, error)
	GetApplicationVersion(ctx context.Context, workspaceID, developerID, appID, versionID string) (ApplicationVersion, error)
	GetLatestApplicationVersion(ctx context.Context, workspaceID, developerID, appID string) (ApplicationVersion, error)
	ListApplicationVersions(ctx context.Context, workspaceID, developerID, appID string) ([]ApplicationVersion, error)

	// Application Component Registration
	RegisterComponent(ctx context.Context, workspaceID, developerID string, comp ApplicationComponent) error
	ListComponents(ctx context.Context, workspaceID, developerID, appID, versionID string) ([]ApplicationComponent, error)

	// Deployment Records & Status Tracking
	CreateDeployment(ctx context.Context, workspaceID, developerID string, dep Deployment) error
	GetDeployment(ctx context.Context, workspaceID, developerID, deploymentID string) (Deployment, error)
	ListDeployments(ctx context.Context, workspaceID, developerID, appID string) ([]Deployment, error)
}
