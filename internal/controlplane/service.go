package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var slugPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{1,38}[a-z0-9])?$`)

// Service orchestrates multi-tenant lifecycle, membership RBAC, and quota enforcement.
type Service struct {
	repo Repository
}

// NewService constructs a Control Plane Service backed by the provided Repository.
func NewService(repo Repository) *Service {
	return &Service{repo: repo}
}

// GenerateAPIKey creates a raw secret key (shown once to the developer) and its SHA-256 hash.
func GenerateAPIKey() (rawKey string, keyHash string, prefix string, err error) {
	b := make([]byte, 24) // 192 bits of entropy
	if _, err := rand.Read(b); err != nil {
		return "", "", "", fmt.Errorf("generate api key bytes: %w", err)
	}
	secret := hex.EncodeToString(b)
	rawKey = "zel_live_" + secret
	prefix = rawKey[:16]
	keyHash = HashAPIKey(rawKey)
	return rawKey, keyHash, prefix, nil
}

// HashAPIKey produces a deterministic hex-encoded SHA-256 digest of a raw API key.
func HashAPIKey(rawKey string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawKey)))
	return hex.EncodeToString(sum[:])
}

// RegisterDeveloperInput holds parameters for automated tenant onboarding.
type RegisterDeveloperInput struct {
	Email         string `json:"email"`
	Name          string `json:"name"`
	WorkspaceName string `json:"workspace_name"`
	WorkspaceSlug string `json:"workspace_slug"`
}

// RegisterDeveloperOutput returns the created developer, workspace, and one-time raw API key.
type RegisterDeveloperOutput struct {
	Developer Developer `json:"developer"`
	Workspace Workspace `json:"workspace"`
	APIKey    string    `json:"api_key"`
	KeyPrefix string    `json:"key_prefix"`
}

// RegisterDeveloper automates tenant onboarding: creates developer, default workspace,
// owner membership, and initial API credentials atomically.
func (s *Service) RegisterDeveloper(ctx context.Context, in RegisterDeveloperInput) (RegisterDeveloperOutput, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	name := strings.TrimSpace(in.Name)
	if email == "" || !strings.Contains(email, "@") {
		return RegisterDeveloperOutput{}, fmt.Errorf("%w: valid email is required", ErrInvalidInput)
	}
	if name == "" {
		return RegisterDeveloperOutput{}, fmt.Errorf("%w: developer name is required", ErrInvalidInput)
	}

	wsName := strings.TrimSpace(in.WorkspaceName)
	if wsName == "" {
		wsName = name + "'s Workspace"
	}

	wsSlug := strings.ToLower(strings.TrimSpace(in.WorkspaceSlug))
	if wsSlug == "" {
		wsSlug = deriveDefaultSlug(email)
	}
	if !slugPattern.MatchString(wsSlug) {
		return RegisterDeveloperOutput{}, fmt.Errorf("%w: workspace_slug must be 3-40 lowercase alphanumeric characters or hyphens", ErrInvalidInput)
	}

	devID, err := NewID("dev")
	if err != nil {
		return RegisterDeveloperOutput{}, err
	}
	wsID, err := NewID("ws")
	if err != nil {
		return RegisterDeveloperOutput{}, err
	}
	keyID, err := NewID("key")
	if err != nil {
		return RegisterDeveloperOutput{}, err
	}

	rawKey, keyHash, prefix, err := GenerateAPIKey()
	if err != nil {
		return RegisterDeveloperOutput{}, err
	}

	now := time.Now().UTC()

	dev := Developer{
		ID:        devID,
		Email:     email,
		Name:      name,
		CreatedAt: now,
		UpdatedAt: now,
	}

	ws := Workspace{
		ID:        wsID,
		Name:      wsName,
		Slug:      wsSlug,
		OwnerID:   devID,
		Quotas:    DefaultTenantQuotas(),
		CreatedAt: now,
		UpdatedAt: now,
	}

	member := WorkspaceMember{
		WorkspaceID: wsID,
		DeveloperID: devID,
		Role:        RoleOwner,
		JoinedAt:    now,
	}

	apiKey := APIKey{
		ID:          keyID,
		WorkspaceID: wsID,
		DeveloperID: devID,
		KeyHash:     keyHash,
		Prefix:      prefix,
		CreatedAt:   now,
	}

	if err := s.repo.OnboardDeveloper(ctx, dev, ws, member, apiKey); err != nil {
		return RegisterDeveloperOutput{}, err
	}

	return RegisterDeveloperOutput{
		Developer: dev,
		Workspace: ws,
		APIKey:    rawKey,
		KeyPrefix: prefix,
	}, nil
}

// ResolveTenantAccess authenticates a raw API key and verifies workspace membership.
func (s *Service) ResolveTenantAccess(ctx context.Context, rawKey, targetWorkspaceID, targetSlug string) (TenantContext, error) {
	if strings.TrimSpace(rawKey) == "" {
		return TenantContext{}, ErrUnauthorized
	}

	keyRecord, err := s.repo.GetAPIKeyByHash(ctx, HashAPIKey(rawKey))
	if err != nil {
		return TenantContext{}, ErrUnauthorized
	}

	activeWorkspaceID := keyRecord.WorkspaceID

	if targetSlug != "" {
		ws, err := s.repo.GetWorkspaceBySlug(ctx, targetSlug)
		if err != nil {
			return TenantContext{}, ErrNotFound
		}
		activeWorkspaceID = ws.ID
	} else if targetWorkspaceID != "" {
		activeWorkspaceID = targetWorkspaceID
	}

	member, err := s.repo.GetWorkspaceMembership(ctx, activeWorkspaceID, keyRecord.DeveloperID)
	if err != nil {
		return TenantContext{}, ErrNotFound
	}

	ws, err := s.repo.GetWorkspaceByID(ctx, activeWorkspaceID)
	if err != nil {
		return TenantContext{}, ErrNotFound
	}

	return TenantContext{
		DeveloperID: keyRecord.DeveloperID,
		WorkspaceID: ws.ID,
		Role:        member.Role,
		Quotas:      ws.Quotas,
	}, nil
}

// GetDeveloperProfile returns the authenticated developer and their active workspace details.
func (s *Service) GetDeveloperProfile(ctx context.Context, requestedDevID string) (Developer, Workspace, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return Developer{}, Workspace{}, ErrUnauthorized
	}

	if requestedDevID != "" && requestedDevID != tc.DeveloperID {
		return Developer{}, Workspace{}, ErrNotFound
	}

	dev, err := s.repo.GetDeveloperByID(ctx, tc.DeveloperID)
	if err != nil {
		return Developer{}, Workspace{}, err
	}

	ws, err := s.repo.GetWorkspaceByID(ctx, tc.WorkspaceID)
	if err != nil {
		return Developer{}, Workspace{}, err
	}

	return dev, ws, nil
}

// OffboardWorkspace permanently deletes the active tenant workspace and all owned data.
func (s *Service) OffboardWorkspace(ctx context.Context) error {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return ErrUnauthorized
	}

	if tc.Role != RoleOwner {
		return fmt.Errorf("%w: only workspace owners can delete a workspace", ErrForbidden)
	}

	return s.repo.DeleteWorkspaceCascade(ctx, tc.WorkspaceID)
}

// CreateApplicationInput holds parameters for registering a new logical application.
type CreateApplicationInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Environment string `json:"environment"`
}

// CreateApplication atomically registers an application and assigns the authenticated caller
// as its initial owner in application_members.
func (s *Service) CreateApplication(ctx context.Context, in CreateApplicationInput) (Application, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return Application{}, ErrUnauthorized
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		return Application{}, fmt.Errorf("%w: application name is required", ErrInvalidInput)
	}

	env := strings.ToLower(strings.TrimSpace(in.Environment))
	if env == "" {
		env = "development"
	}
	if !isValidEnvironment(env) {
		return Application{}, fmt.Errorf("%w: environment must be development, staging, or production", ErrInvalidInput)
	}

	currentCount, err := s.repo.CountApplications(ctx, tc.WorkspaceID)
	if err != nil {
		return Application{}, err
	}
	if currentCount >= tc.Quotas.MaxApplications {
		return Application{}, fmt.Errorf("%w: limit of %d applications reached for workspace", ErrQuotaExceeded, tc.Quotas.MaxApplications)
	}

	appID, err := NewID("app")
	if err != nil {
		return Application{}, err
	}

	now := time.Now().UTC()
	app := Application{
		ID:          appID,
		WorkspaceID: tc.WorkspaceID,
		CreatedBy:   tc.DeveloperID,
		Name:        name,
		Description: strings.TrimSpace(in.Description),
		Environment: env,
		Status:      AppStatusCreated,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	owner := ApplicationMember{
		ApplicationID: appID,
		DeveloperID:   tc.DeveloperID,
		Role:          AppRoleOwner,
		AddedAt:       now,
	}

	if err := s.repo.CreateApplicationWithOwner(ctx, app, owner); err != nil {
		return Application{}, err
	}

	return app, nil
}

// GetApplication retrieves a single application strictly scoped to workspace + membership.
func (s *Service) GetApplication(ctx context.Context, appID string) (Application, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return Application{}, ErrUnauthorized
	}
	return s.repo.GetApplication(ctx, tc.WorkspaceID, tc.DeveloperID, appID)
}

// ListApplications returns applications visible to the authenticated developer,
// supporting filtering by owner ("me" or a specific developer ID), environment, and status.
func (s *Service) ListApplications(ctx context.Context, filter ApplicationFilter) ([]Application, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return nil, ErrUnauthorized
	}

	if strings.EqualFold(strings.TrimSpace(filter.OwnerID), "me") {
		filter.OwnerID = tc.DeveloperID
	}

	if filter.Environment != "" {
		env := strings.ToLower(strings.TrimSpace(filter.Environment))
		if !isValidEnvironment(env) {
			return nil, fmt.Errorf("%w: environment filter must be development, staging, or production", ErrInvalidInput)
		}
		filter.Environment = env
	}

	if filter.Status != "" && !isValidAppStatus(filter.Status) {
		return nil, fmt.Errorf("%w: invalid status filter %q", ErrInvalidInput, filter.Status)
	}

	return s.repo.ListApplications(ctx, tc.WorkspaceID, tc.DeveloperID, filter)
}

// UpdateApplicationInput uses pointer fields so PATCH requests only update supplied attributes.
type UpdateApplicationInput struct {
	Name        *string    `json:"name"`
	Description *string    `json:"description"`
	Environment *string    `json:"environment"`
	Status      *AppStatus `json:"status"`
}

// UpdateApplication modifies mutable metadata on an application where caller is owner or maintainer.
func (s *Service) UpdateApplication(ctx context.Context, appID string, in UpdateApplicationInput) (Application, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return Application{}, ErrUnauthorized
	}

	app, err := s.repo.GetApplication(ctx, tc.WorkspaceID, tc.DeveloperID, appID)
	if err != nil {
		return Application{}, err
	}

	if in.Name != nil {
		trimmed := strings.TrimSpace(*in.Name)
		if trimmed == "" {
			return Application{}, fmt.Errorf("%w: application name cannot be empty", ErrInvalidInput)
		}
		app.Name = trimmed
	}

	if in.Description != nil {
		app.Description = strings.TrimSpace(*in.Description)
	}

	if in.Environment != nil {
		env := strings.ToLower(strings.TrimSpace(*in.Environment))
		if !isValidEnvironment(env) {
			return Application{}, fmt.Errorf("%w: environment must be development, staging, or production", ErrInvalidInput)
		}
		app.Environment = env
	}

	if in.Status != nil {
		if !isValidAppStatus(*in.Status) {
			return Application{}, fmt.Errorf("%w: invalid application status %q", ErrInvalidInput, *in.Status)
		}
		app.Status = *in.Status
	}

	app.UpdatedAt = time.Now().UTC()

	if err := s.repo.UpdateApplication(ctx, tc.WorkspaceID, tc.DeveloperID, app); err != nil {
		return Application{}, err
	}

	return app, nil
}

// DeleteApplication removes an application if the caller is an application owner.
func (s *Service) DeleteApplication(ctx context.Context, appID string) error {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return ErrUnauthorized
	}

	return s.repo.DeleteApplication(ctx, tc.WorkspaceID, tc.DeveloperID, appID)
}

// AddApplicationMemberInput defines parameters for adding a collaborator to an application.
type AddApplicationMemberInput struct {
	DeveloperID string        `json:"developer_id"`
	Role        AppMemberRole `json:"role"`
}

// AddApplicationMember grants a workspace member access to a specific application.
func (s *Service) AddApplicationMember(ctx context.Context, appID string, in AddApplicationMemberInput) (ApplicationMember, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return ApplicationMember{}, ErrUnauthorized
	}

	targetDevID := strings.TrimSpace(in.DeveloperID)
	if targetDevID == "" {
		return ApplicationMember{}, fmt.Errorf("%w: developer_id is required", ErrInvalidInput)
	}

	role := in.Role
	if role == "" {
		role = AppRoleMaintainer
	}
	if !isValidAppMemberRole(role) {
		return ApplicationMember{}, fmt.Errorf("%w: role must be owner, maintainer, or viewer", ErrInvalidInput)
	}

	member := ApplicationMember{
		ApplicationID: appID,
		DeveloperID:   targetDevID,
		Role:          role,
		AddedAt:       time.Now().UTC(),
	}

	if err := s.repo.AddApplicationMember(ctx, tc.WorkspaceID, tc.DeveloperID, member); err != nil {
		return ApplicationMember{}, err
	}

	return member, nil
}

// ListApplicationMembers returns all members and roles attached to an application.
func (s *Service) ListApplicationMembers(ctx context.Context, appID string) ([]ApplicationMember, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return nil, ErrUnauthorized
	}
	return s.repo.ListApplicationMembers(ctx, tc.WorkspaceID, tc.DeveloperID, appID)
}

// RemoveApplicationMember revokes a developer's access to an application.
func (s *Service) RemoveApplicationMember(ctx context.Context, appID, targetDeveloperID string) error {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return ErrUnauthorized
	}
	return s.repo.RemoveApplicationMember(ctx, tc.WorkspaceID, tc.DeveloperID, appID, targetDeveloperID)
}

// CreateApplicationVersionInput defines parameters for recording an immutable version snapshot.
type CreateApplicationVersionInput struct {
	SemanticVersion string `json:"semantic_version"`
	SchemaVersion   string `json:"schema_version"`
	ManifestYAML    string `json:"manifest_yaml"`
}

// CreateApplicationVersion creates a new immutable version record without overwriting prior versions.
func (s *Service) CreateApplicationVersion(ctx context.Context, appID string, in CreateApplicationVersionInput) (ApplicationVersion, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return ApplicationVersion{}, ErrUnauthorized
	}

	semVer := strings.TrimSpace(in.SemanticVersion)
	if semVer == "" {
		semVer = "0.1.0"
	}

	schemaVer := strings.TrimSpace(in.SchemaVersion)
	if schemaVer == "" {
		schemaVer = "zel.dev/v1"
	}

	verID, err := NewID("ver")
	if err != nil {
		return ApplicationVersion{}, err
	}

	ver := ApplicationVersion{
		ID:              verID,
		ApplicationID:   appID,
		SemanticVersion: semVer,
		SchemaVersion:   schemaVer,
		ManifestYAML:    in.ManifestYAML,
		CreatedBy:       tc.DeveloperID,
		CreatedAt:       time.Now().UTC(),
	}

	return s.repo.CreateApplicationVersion(ctx, tc.WorkspaceID, tc.DeveloperID, ver)
}

// GetApplicationVersion retrieves a specific immutable version record.
func (s *Service) GetApplicationVersion(ctx context.Context, appID, versionID string) (ApplicationVersion, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return ApplicationVersion{}, ErrUnauthorized
	}
	return s.repo.GetApplicationVersion(ctx, tc.WorkspaceID, tc.DeveloperID, appID, versionID)
}

// ListApplicationVersions lists all immutable versions for an application in descending order.
func (s *Service) ListApplicationVersions(ctx context.Context, appID string) ([]ApplicationVersion, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return nil, ErrUnauthorized
	}
	return s.repo.ListApplicationVersions(ctx, tc.WorkspaceID, tc.DeveloperID, appID)
}

// RegisterComponentInput defines parameters for registering an application component.
type RegisterComponentInput struct {
	Name            string         `json:"name"`
	ComponentType   ComponentType  `json:"component_type"`
	Runtime         string         `json:"runtime"`
	Framework       string         `json:"framework"`
	Config          map[string]any `json:"config"`
	ProviderBinding map[string]any `json:"provider_binding"`
}

// RegisterComponent binds a backend, database, storage, or worker definition to an application version.
func (s *Service) RegisterComponent(ctx context.Context, appID, versionID string, in RegisterComponentInput) (ApplicationComponent, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return ApplicationComponent{}, ErrUnauthorized
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		return ApplicationComponent{}, fmt.Errorf("%w: component name is required", ErrInvalidInput)
	}

	if !isValidComponentType(in.ComponentType) {
		return ApplicationComponent{}, fmt.Errorf("%w: component_type must be backend, database, storage, or worker", ErrInvalidInput)
	}

	compID, err := NewID("cmp")
	if err != nil {
		return ApplicationComponent{}, err
	}

	cfg := in.Config
	if cfg == nil {
		cfg = map[string]any{}
	}
	binding := in.ProviderBinding
	if binding == nil {
		binding = map[string]any{}
	}

	comp := ApplicationComponent{
		ID:              compID,
		ApplicationID:   appID,
		VersionID:       versionID,
		Name:            name,
		ComponentType:   in.ComponentType,
		Runtime:         strings.TrimSpace(in.Runtime),
		Framework:       strings.TrimSpace(in.Framework),
		Config:          cfg,
		ProviderBinding: binding,
		Status:          "configured",
		CreatedAt:       time.Now().UTC(),
	}

	if err := s.repo.RegisterComponent(ctx, tc.WorkspaceID, tc.DeveloperID, comp); err != nil {
		return ApplicationComponent{}, err
	}

	return comp, nil
}

// ListComponents returns all registered components for a specific application version.
func (s *Service) ListComponents(ctx context.Context, appID, versionID string) ([]ApplicationComponent, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return nil, ErrUnauthorized
	}
	return s.repo.ListComponents(ctx, tc.WorkspaceID, tc.DeveloperID, appID, versionID)
}

// CreateDeploymentInput defines parameters for triggering a deployment record.
type CreateDeploymentInput struct {
	VersionID   string `json:"version_id"`
	Environment string `json:"environment"`
}

// CreateDeployment records a new deployment attempt for an immutable application version.
func (s *Service) CreateDeployment(ctx context.Context, appID string, in CreateDeploymentInput) (Deployment, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return Deployment{}, ErrUnauthorized
	}

	versionID := strings.TrimSpace(in.VersionID)
	if versionID == "" {
		return Deployment{}, fmt.Errorf("%w: version_id is required", ErrInvalidInput)
	}

	// Fetch application to verify membership and inherit default target environment if omitted.
	app, err := s.repo.GetApplication(ctx, tc.WorkspaceID, tc.DeveloperID, appID)
	if err != nil {
		return Deployment{}, err
	}

	env := strings.ToLower(strings.TrimSpace(in.Environment))
	if env == "" {
		env = app.Environment
	}
	if !isValidEnvironment(env) {
		return Deployment{}, fmt.Errorf("%w: environment must be development, staging, or production", ErrInvalidInput)
	}

	depID, err := NewID("dep")
	if err != nil {
		return Deployment{}, err
	}

	dep := Deployment{
		ID:            depID,
		ApplicationID: appID,
		VersionID:     versionID,
		Environment:   env,
		Status:        DeploymentQueued,
		TriggeredBy:   tc.DeveloperID,
		StartedAt:     time.Now().UTC(),
	}

	if err := s.repo.CreateDeployment(ctx, tc.WorkspaceID, tc.DeveloperID, dep); err != nil {
		return Deployment{}, err
	}

	return dep, nil
}

// GetDeployment retrieves a specific deployment record scoped to workspace + membership.
func (s *Service) GetDeployment(ctx context.Context, deploymentID string) (Deployment, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return Deployment{}, ErrUnauthorized
	}
	return s.repo.GetDeployment(ctx, tc.WorkspaceID, tc.DeveloperID, deploymentID)
}

// ListDeployments returns deployment history for an application.
func (s *Service) ListDeployments(ctx context.Context, appID string) ([]Deployment, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return nil, ErrUnauthorized
	}
	return s.repo.ListDeployments(ctx, tc.WorkspaceID, tc.DeveloperID, appID)
}

func isValidEnvironment(env string) bool {
	return env == "development" || env == "staging" || env == "production"
}

func isValidAppStatus(status AppStatus) bool {
	switch status {
	case AppStatusCreated, AppStatusConfigured, AppStatusReadyForDeployment, AppStatusDeployed, AppStatusFailed, AppStatusSuspended, AppStatusDeleted:
		return true
	default:
		return false
	}
}

func isValidAppMemberRole(role AppMemberRole) bool {
	switch role {
	case AppRoleOwner, AppRoleMaintainer, AppRoleViewer:
		return true
	default:
		return false
	}
}

func isValidComponentType(t ComponentType) bool {
	switch t {
	case ComponentBackend, ComponentDatabase, ComponentStorage, ComponentWorker:
		return true
	default:
		return false
	}
}

func deriveDefaultSlug(email string) string {
	local := strings.Split(email, "@")[0]
	var b strings.Builder
	for _, r := range strings.ToLower(local) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	base := strings.Trim(b.String(), "-")
	if len(base) < 3 {
		base = "ws-" + base
	}
	if len(base) > 30 {
		base = base[:30]
	}
	suffix := make([]byte, 2)
	_, _ = rand.Read(suffix)
	return base + "-" + hex.EncodeToString(suffix)
}
