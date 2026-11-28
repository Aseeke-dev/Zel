package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"zel/internal/github"
	"zel/pkg/manifest"
)

var slugRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$`)

// ManifestValidationError wraps pkg/manifest.ValidationError as an ErrInvalidInput
// so HTTP handlers return 400 Bad Request alongside field-level diagnostic details.
type ManifestValidationError struct {
	Validation *manifest.ValidationError
}

func (e *ManifestValidationError) Error() string {
	return e.Validation.Error()
}

func (e *ManifestValidationError) Unwrap() error {
	return ErrInvalidInput
}

// Service coordinates domain rules, quotas, manifest parsing, and repository persistence.
type Service struct {
	repo Repository
}

// NewService constructs a control plane Service backed by Repository.
func NewService(repo Repository) *Service {
	return &Service{repo: repo}
}

// HashAPIKey produces a deterministic SHA-256 hex digest of a raw bearer token.
func HashAPIKey(rawKey string) string {
	sum := sha256.Sum256([]byte(rawKey))
	return hex.EncodeToString(sum[:])
}

func generateAPIKey() (rawKey, prefix, hash string, err error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", "", "", fmt.Errorf("generate api key: %w", err)
	}
	rawKey = "zel_live_" + hex.EncodeToString(b)
	prefix = rawKey[:16]
	hash = HashAPIKey(rawKey)
	return rawKey, prefix, hash, nil
}

// --- Tenant Onboarding & Authentication ---

type OnboardInput struct {
	Email         string `json:"email"`
	Name          string `json:"name"`
	WorkspaceSlug string `json:"workspace_slug"`
	WorkspaceName string `json:"workspace_name"`
}

type OnboardResult struct {
	Developer Developer `json:"developer"`
	Workspace Workspace `json:"workspace"`
	APIKey    string    `json:"api_key"`
	KeyPrefix string    `json:"key_prefix"`
}

func (s *Service) OnboardDeveloper(ctx context.Context, in OnboardInput) (OnboardResult, error) {
	email := strings.ToLower(strings.TrimSpace(in.Email))
	name := strings.TrimSpace(in.Name)
	slug := strings.ToLower(strings.TrimSpace(in.WorkspaceSlug))
	wsName := strings.TrimSpace(in.WorkspaceName)

	if email == "" || !strings.Contains(email, "@") {
		return OnboardResult{}, fmt.Errorf("%w: valid email is required", ErrInvalidInput)
	}
	if name == "" {
		return OnboardResult{}, fmt.Errorf("%w: developer name is required", ErrInvalidInput)
	}
	if !slugRegex.MatchString(slug) {
		return OnboardResult{}, fmt.Errorf("%w: workspace_slug must be 3-40 lowercase alphanumeric characters or hyphens", ErrInvalidInput)
	}
	if wsName == "" {
		wsName = name + "'s Workspace"
	}

	devID, err := NewID("dev")
	if err != nil {
		return OnboardResult{}, err
	}
	wsID, err := NewID("ws")
	if err != nil {
		return OnboardResult{}, err
	}
	keyID, err := NewID("key")
	if err != nil {
		return OnboardResult{}, err
	}
	rawKey, prefix, keyHash, err := generateAPIKey()
	if err != nil {
		return OnboardResult{}, err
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
		Slug:      slug,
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
		return OnboardResult{}, err
	}

	return OnboardResult{
		Developer: dev,
		Workspace: ws,
		APIKey:    rawKey,
		KeyPrefix: prefix,
	}, nil
}

// AuthenticateToken validates a bearer token and resolves its workspace (or requested override).
func (s *Service) AuthenticateToken(ctx context.Context, rawToken, requestedWorkspaceID, requestedWorkspaceSlug string) (Developer, Workspace, WorkspaceMember, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return Developer{}, Workspace{}, WorkspaceMember{}, ErrUnauthorized
	}

	key, err := s.repo.GetAPIKeyByHash(ctx, HashAPIKey(rawToken))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Developer{}, Workspace{}, WorkspaceMember{}, ErrUnauthorized
		}
		return Developer{}, Workspace{}, WorkspaceMember{}, err
	}

	dev, err := s.repo.GetDeveloperByID(ctx, key.DeveloperID)
	if err != nil {
		return Developer{}, Workspace{}, WorkspaceMember{}, err
	}

	targetWorkspaceID := key.WorkspaceID
	if requestedWorkspaceSlug != "" {
		wsBySlug, err := s.repo.GetWorkspaceBySlug(ctx, requestedWorkspaceSlug)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return Developer{}, Workspace{}, WorkspaceMember{}, ErrForbidden
			}
			return Developer{}, Workspace{}, WorkspaceMember{}, err
		}
		targetWorkspaceID = wsBySlug.ID
	} else if requestedWorkspaceID != "" {
		targetWorkspaceID = strings.TrimSpace(requestedWorkspaceID)
	}

	member, err := s.repo.GetWorkspaceMembership(ctx, targetWorkspaceID, dev.ID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Developer{}, Workspace{}, WorkspaceMember{}, ErrForbidden
		}
		return Developer{}, Workspace{}, WorkspaceMember{}, err
	}

	ws, err := s.repo.GetWorkspaceByID(ctx, targetWorkspaceID)
	if err != nil {
		return Developer{}, Workspace{}, WorkspaceMember{}, err
	}

	return dev, ws, member, nil
}

func (s *Service) DeleteCurrentWorkspace(ctx context.Context, workspaceID, developerID string) error {
	member, err := s.repo.GetWorkspaceMembership(ctx, workspaceID, developerID)
	if err != nil {
		return err
	}
	if member.Role != RoleOwner {
		return fmt.Errorf("%w: only workspace owners can delete a workspace", ErrForbidden)
	}
	return s.repo.DeleteWorkspaceCascade(ctx, workspaceID)
}

// --- Applications CRUD ---

type CreateApplicationInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Environment string `json:"environment"`
}

func (s *Service) CreateApplication(ctx context.Context, workspaceID, developerID string, in CreateApplicationInput) (Application, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return Application{}, fmt.Errorf("%w: application name is required", ErrInvalidInput)
	}

	env := strings.ToLower(strings.TrimSpace(in.Environment))
	if env == "" {
		env = "development"
	}
	if env != "development" && env != "staging" && env != "production" {
		return Application{}, fmt.Errorf("%w: environment must be development, staging, or production", ErrInvalidInput)
	}

	ws, err := s.repo.GetWorkspaceByID(ctx, workspaceID)
	if err != nil {
		return Application{}, err
	}
	currentCount, err := s.repo.CountApplications(ctx, workspaceID)
	if err != nil {
		return Application{}, err
	}
	if currentCount >= ws.Quotas.MaxApplications {
		return Application{}, fmt.Errorf("%w: workspace limit of %d applications reached", ErrQuotaExceeded, ws.Quotas.MaxApplications)
	}

	appID, err := NewID("app")
	if err != nil {
		return Application{}, err
	}

	now := time.Now().UTC()
	app := Application{
		ID:          appID,
		WorkspaceID: workspaceID,
		CreatedBy:   developerID,
		Name:        name,
		Description: strings.TrimSpace(in.Description),
		Environment: env,
		Status:      AppStatusCreated,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	ownerMember := ApplicationMember{
		ApplicationID: appID,
		DeveloperID:   developerID,
		Role:          AppRoleOwner,
		AddedAt:       now,
	}

	if err := s.repo.CreateApplicationWithOwner(ctx, app, ownerMember); err != nil {
		return Application{}, err
	}
	return app, nil
}

func (s *Service) GetApplication(ctx context.Context, workspaceID, developerID, appID string) (Application, error) {
	return s.repo.GetApplication(ctx, workspaceID, developerID, appID)
}

func (s *Service) ListApplications(ctx context.Context, workspaceID, developerID string, filter ApplicationFilter) ([]Application, error) {
	if filter.OwnerID == "me" {
		filter.OwnerID = developerID
	}
	if filter.Status != "" && !IsValidAppStatus(filter.Status) {
		return nil, fmt.Errorf("%w: invalid status filter %q", ErrInvalidInput, filter.Status)
	}
	return s.repo.ListApplications(ctx, workspaceID, developerID, filter)
}

type UpdateApplicationInput struct {
	Name        *string    `json:"name"`
	Description *string    `json:"description"`
	Environment *string    `json:"environment"`
	Status      *AppStatus `json:"status"`
}

func (s *Service) UpdateApplication(ctx context.Context, workspaceID, developerID, appID string, in UpdateApplicationInput) (Application, error) {
	app, err := s.repo.GetApplication(ctx, workspaceID, developerID, appID)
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
		if env != "development" && env != "staging" && env != "production" {
			return Application{}, fmt.Errorf("%w: invalid environment %q", ErrInvalidInput, env)
		}
		app.Environment = env
	}
	if in.Status != nil {
		if err := ValidateTransition(app.Status, *in.Status); err != nil {
			return Application{}, err
		}
		app.Status = *in.Status
	}

	app.UpdatedAt = time.Now().UTC()
	if err := s.repo.UpdateApplication(ctx, workspaceID, developerID, app); err != nil {
		return Application{}, err
	}
	return app, nil
}

func (s *Service) DeleteApplication(ctx context.Context, workspaceID, developerID, appID string) error {
	return s.repo.DeleteApplication(ctx, workspaceID, developerID, appID)
}

// --- Descriptor Engine & Lifecycle State Machine (Week 3) ---

// RegisterDescriptorResult bundles the newly created immutable version, its registered
// components, the normalized manifest, and the updated application lifecycle state.
type RegisterDescriptorResult struct {
	Application Application            `json:"application"`
	Version     ApplicationVersion     `json:"version"`
	Components  []ApplicationComponent `json:"components"`
	Manifest    manifest.Manifest      `json:"manifest"`
}

// DescriptorView returns a stored immutable descriptor version alongside its components.
type DescriptorView struct {
	ApplicationID string                 `json:"application_id"`
	Version       ApplicationVersion     `json:"version"`
	Components    []ApplicationComponent `json:"components"`
	Manifest      *manifest.Manifest     `json:"manifest,omitempty"`
	ManifestYAML  string                 `json:"manifest_yaml"`
}

// LifecycleStateView exposes an application's current state and permitted next transitions.
type LifecycleStateView struct {
	ApplicationID     string      `json:"application_id"`
	Status            AppStatus   `json:"status"`
	AllowedNextStates []AppStatus `json:"allowed_next_states"`
	UpdatedAt         time.Time   `json:"updated_at"`
}

// ValidateManifest parses and validates raw agent.yaml bytes without persisting state.
func (s *Service) ValidateManifest(rawYAML []byte) (manifest.Manifest, error) {
	m, err := manifest.ParseAndValidate(rawYAML)
	if err != nil {
		var valErr *manifest.ValidationError
		if errors.As(err, &valErr) {
			return manifest.Manifest{}, &ManifestValidationError{Validation: valErr}
		}
		return manifest.Manifest{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return m, nil
}

// ValidateApplicationManifest verifies caller access to appID and dry-run validates agent.yaml.
func (s *Service) ValidateApplicationManifest(ctx context.Context, workspaceID, developerID, appID string, rawYAML []byte) (manifest.Manifest, error) {
	if _, err := s.repo.GetApplication(ctx, workspaceID, developerID, appID); err != nil {
		return manifest.Manifest{}, err
	}
	return s.ValidateManifest(rawYAML)
}

// RegisterDescriptor validates agent.yaml, creates a new immutable version without overwriting
// prior versions, registers all declared components, and transitions the app to 'configured'.
func (s *Service) RegisterDescriptor(ctx context.Context, workspaceID, developerID, appID string, rawYAML []byte) (RegisterDescriptorResult, error) {
	m, err := s.ValidateManifest(rawYAML)
	if err != nil {
		return RegisterDescriptorResult{}, err
	}

	verID, err := NewID("ver")
	if err != nil {
		return RegisterDescriptorResult{}, err
	}

	now := time.Now().UTC()
	ver := ApplicationVersion{
		ID:              verID,
		ApplicationID:   appID,
		SemanticVersion: m.Application.Version,
		SchemaVersion:   m.APIVersion,
		ManifestYAML:    string(rawYAML),
		Discovery:       m.Discovery,
		Interfaces:      m.Interfaces,
		Capabilities:    m.Capabilities,
		CreatedBy:       developerID,
		CreatedAt:       now,
	}

	// Build components in deterministic sorted key order.
	compNames := make([]string, 0, len(m.Components))
	for name := range m.Components {
		compNames = append(compNames, name)
	}
	sort.Strings(compNames)

	components := make([]ApplicationComponent, 0, len(compNames))
	for _, name := range compNames {
		spec := m.Components[name]
		compID, err := NewID("comp")
		if err != nil {
			return RegisterDescriptorResult{}, err
		}
		components = append(components, ApplicationComponent{
			ID:              compID,
			ApplicationID:   appID,
			VersionID:       verID,
			Name:            name,
			ComponentType:   ComponentType(spec.Type),
			Runtime:         spec.Runtime,
			Framework:       spec.Framework,
			Config:          spec.ToConfigMap(),
			ProviderBinding: map[string]any{},
			Status:          "configured",
			CreatedAt:       now,
		})
	}

	createdVer, updatedApp, err := s.repo.RegisterDescriptor(ctx, workspaceID, developerID, ver, components)
	if err != nil {
		return RegisterDescriptorResult{}, err
	}

	return RegisterDescriptorResult{
		Application: updatedApp,
		Version:     createdVer,
		Components:  components,
		Manifest:    m,
	}, nil
}

// GetDescriptor retrieves either a specific version (when versionID != "") or the latest version.
func (s *Service) GetDescriptor(ctx context.Context, workspaceID, developerID, appID, versionID string) (DescriptorView, error) {
	var ver ApplicationVersion
	var err error
	if versionID == "" {
		ver, err = s.repo.GetLatestApplicationVersion(ctx, workspaceID, developerID, appID)
	} else {
		ver, err = s.repo.GetApplicationVersion(ctx, workspaceID, developerID, appID, versionID)
	}
	if err != nil {
		return DescriptorView{}, err
	}

	components, err := s.repo.ListComponents(ctx, workspaceID, developerID, appID, ver.ID)
	if err != nil {
		return DescriptorView{}, err
	}

	view := DescriptorView{
		ApplicationID: appID,
		Version:       ver,
		Components:    components,
		ManifestYAML:  ver.ManifestYAML,
	}
	if ver.ManifestYAML != "" {
		if parsed, parseErr := manifest.ParseAndValidate([]byte(ver.ManifestYAML)); parseErr == nil {
			view.Manifest = &parsed
		}
	}
	return view, nil
}

func (s *Service) GetLifecycleState(ctx context.Context, workspaceID, developerID, appID string) (LifecycleStateView, error) {
	app, err := s.repo.GetApplication(ctx, workspaceID, developerID, appID)
	if err != nil {
		return LifecycleStateView{}, err
	}
	return LifecycleStateView{
		ApplicationID:     app.ID,
		Status:            app.Status,
		AllowedNextStates: AllowedTransitions(app.Status),
		UpdatedAt:         app.UpdatedAt,
	}, nil
}

func (s *Service) TransitionLifecycle(ctx context.Context, workspaceID, developerID, appID string, targetStatus AppStatus) (LifecycleStateView, error) {
	app, err := s.repo.TransitionApplicationLifecycle(ctx, workspaceID, developerID, appID, targetStatus)
	if err != nil {
		return LifecycleStateView{}, err
	}
	return LifecycleStateView{
		ApplicationID:     app.ID,
		Status:            app.Status,
		AllowedNextStates: AllowedTransitions(app.Status),
		UpdatedAt:         app.UpdatedAt,
	}, nil
}

// --- Application Membership RBAC ---

type AddApplicationMemberInput struct {
	DeveloperID string        `json:"developer_id"`
	Role        AppMemberRole `json:"role"`
}

func (s *Service) AddApplicationMember(ctx context.Context, workspaceID, actorDeveloperID, appID string, in AddApplicationMemberInput) (ApplicationMember, error) {
	targetID := strings.TrimSpace(in.DeveloperID)
	if targetID == "" {
		return ApplicationMember{}, fmt.Errorf("%w: developer_id is required", ErrInvalidInput)
	}

	role := in.Role
	if role == "" {
		role = AppRoleViewer
	}
	if role != AppRoleOwner && role != AppRoleMaintainer && role != AppRoleViewer {
		return ApplicationMember{}, fmt.Errorf("%w: role must be owner, maintainer, or viewer", ErrInvalidInput)
	}

	member := ApplicationMember{
		ApplicationID: appID,
		DeveloperID:   targetID,
		Role:          role,
		AddedAt:       time.Now().UTC(),
	}
	if err := s.repo.AddApplicationMember(ctx, workspaceID, actorDeveloperID, member); err != nil {
		return ApplicationMember{}, err
	}
	return member, nil
}

func (s *Service) ListApplicationMembers(ctx context.Context, workspaceID, developerID, appID string) ([]ApplicationMember, error) {
	return s.repo.ListApplicationMembers(ctx, workspaceID, developerID, appID)
}

func (s *Service) RemoveApplicationMember(ctx context.Context, workspaceID, actorDeveloperID, appID, targetDeveloperID string) error {
	return s.repo.RemoveApplicationMember(ctx, workspaceID, actorDeveloperID, appID, targetDeveloperID)
}

// --- Application Versions & Components ---

type CreateVersionInput struct {
	SemanticVersion string `json:"semantic_version"`
	SchemaVersion   string `json:"schema_version"`
	ManifestYAML    string `json:"manifest_yaml"`
}

func (s *Service) CreateApplicationVersion(ctx context.Context, workspaceID, developerID, appID string, in CreateVersionInput) (ApplicationVersion, error) {
	semVer := strings.TrimSpace(in.SemanticVersion)
	if semVer == "" {
		semVer = "0.1.0"
	}
	schemaVer := strings.TrimSpace(in.SchemaVersion)
	if schemaVer == "" {
		schemaVer = manifest.APIVersionZelV1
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
		Interfaces:      []manifest.InterfaceSpec{},
		Capabilities:    []manifest.CapabilitySpec{},
		CreatedBy:       developerID,
		CreatedAt:       time.Now().UTC(),
	}
	return s.repo.CreateApplicationVersion(ctx, workspaceID, developerID, ver)
}

func (s *Service) GetApplicationVersion(ctx context.Context, workspaceID, developerID, appID, versionID string) (ApplicationVersion, error) {
	return s.repo.GetApplicationVersion(ctx, workspaceID, developerID, appID, versionID)
}

func (s *Service) ListApplicationVersions(ctx context.Context, workspaceID, developerID, appID string) ([]ApplicationVersion, error) {
	return s.repo.ListApplicationVersions(ctx, workspaceID, developerID, appID)
}

type RegisterComponentInput struct {
	Name          string         `json:"name"`
	ComponentType ComponentType  `json:"component_type"`
	Runtime       string         `json:"runtime"`
	Framework     string         `json:"framework"`
	Config        map[string]any `json:"config"`
}

func (s *Service) RegisterComponent(ctx context.Context, workspaceID, developerID, appID, versionID string, in RegisterComponentInput) (ApplicationComponent, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return ApplicationComponent{}, fmt.Errorf("%w: component name is required", ErrInvalidInput)
	}
	switch in.ComponentType {
	case ComponentCompute, ComponentBackend, ComponentDatabase, ComponentStorage, ComponentWorker:
	default:
		return ApplicationComponent{}, fmt.Errorf("%w: component_type must be compute, backend, database, storage, or worker", ErrInvalidInput)
	}

	compID, err := NewID("comp")
	if err != nil {
		return ApplicationComponent{}, err
	}

	cfg := in.Config
	if cfg == nil {
		cfg = map[string]any{}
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
		ProviderBinding: map[string]any{},
		Status:          "configured",
		CreatedAt:       time.Now().UTC(),
	}
	if err := s.repo.RegisterComponent(ctx, workspaceID, developerID, comp); err != nil {
		return ApplicationComponent{}, err
	}
	return comp, nil
}

func (s *Service) ListComponents(ctx context.Context, workspaceID, developerID, appID, versionID string) ([]ApplicationComponent, error) {
	return s.repo.ListComponents(ctx, workspaceID, developerID, appID, versionID)
}

func (s *Service) ListLatestComponents(ctx context.Context, workspaceID, developerID, appID string) ([]ApplicationComponent, error) {
	return s.repo.ListLatestApplicationComponents(ctx, workspaceID, developerID, appID)
}

// --- Deployments & GitHub Webhook Triggers ---

func (s *Service) CreateDeployment(ctx context.Context, workspaceID, developerID, appID string, in CreateDeploymentInput) (Deployment, bool, error) {
	verID := strings.TrimSpace(in.VersionID)
	env := strings.ToLower(strings.TrimSpace(in.Environment))
	if env != "" && env != "development" && env != "staging" && env != "production" {
		return Deployment{}, false, fmt.Errorf("%w: environment must be development, staging, or production", ErrInvalidInput)
	}

	triggerSource := strings.TrimSpace(in.TriggerSource)
	if triggerSource == "" {
		triggerSource = "manual"
	}

	depID, err := NewID("dep")
	if err != nil {
		return Deployment{}, false, err
	}

	startedAt := time.Now().UTC()
	dep := Deployment{
		ID:             depID,
		ApplicationID:  appID,
		VersionID:      verID,
		Environment:    env,
		CommitSHA:      strings.TrimSpace(in.CommitSHA),
		TriggerSource:  triggerSource,
		IdempotencyKey: strings.TrimSpace(in.IdempotencyKey),
		Status:         DeploymentQueued,
		TriggeredBy:    developerID,
		StartedAt:      &startedAt,
	}
	return s.repo.CreateDeploymentWithJob(ctx, workspaceID, developerID, dep)
}

// TriggerGitHubDeployment implements github.DeploymentTrigger so validated webhook push events
// automatically enqueue asynchronous deployments in the control-plane job queue.
func (s *Service) TriggerGitHubDeployment(
	ctx context.Context,
	req github.DeploymentTriggerRequest,
) (github.TriggeredDeployment, error) {
	app, err := s.repo.GetApplicationByWorkspace(ctx, req.WorkspaceID, req.ApplicationID)
	if err != nil {
		return github.TriggeredDeployment{}, err
	}

	// Ensure an immutable version exists; if the developer connected GitHub before uploading
	// an agent.yaml descriptor, create an initial repository-backed version snapshot automatically.
	latestVer, verErr := s.repo.GetLatestApplicationVersion(ctx, req.WorkspaceID, app.CreatedBy, req.ApplicationID)
	if verErr != nil {
		if !errors.Is(verErr, ErrNotFound) {
			return github.TriggeredDeployment{}, verErr
		}

		verID, idErr := NewID("ver")
		if idErr != nil {
			return github.TriggeredDeployment{}, idErr
		}
		compID, idErr := NewID("comp")
		if idErr != nil {
			return github.TriggeredDeployment{}, idErr
		}

		now := time.Now().UTC()
		createdVer, _, createVerErr := s.repo.RegisterDescriptor(
			ctx,
			req.WorkspaceID,
			app.CreatedBy,
			ApplicationVersion{
				ID:              verID,
				ApplicationID:   req.ApplicationID,
				SemanticVersion: "0.1.0",
				SchemaVersion:   manifest.APIVersionZelV1,
				ManifestYAML:    fmt.Sprintf("# Auto-configured from GitHub push (%s @ %s)\n", req.Branch, req.CommitSHA),
				Interfaces:      []manifest.InterfaceSpec{{Protocol: "rest"}, {Protocol: "mcp"}},
				Capabilities:    []manifest.CapabilitySpec{},
				CreatedBy:       app.CreatedBy,
				CreatedAt:       now,
			},
			[]ApplicationComponent{
				{
					ID:              compID,
					ApplicationID:   req.ApplicationID,
					VersionID:       verID,
					Name:            "app",
					ComponentType:   ComponentCompute,
					Runtime:         "auto",
					Config:          map[string]any{},
					ProviderBinding: map[string]any{},
					Status:          "configured",
					CreatedAt:       now,
				},
			},
		)
		if createVerErr != nil {
			return github.TriggeredDeployment{}, createVerErr
		}
		latestVer = createdVer
	}

	depID, err := NewID("dep")
	if err != nil {
		return github.TriggeredDeployment{}, err
	}

	startedAt := time.Now().UTC()
	dep, _, err := s.repo.CreateDeploymentWithJob(
		ctx,
		req.WorkspaceID,
		app.CreatedBy,
		Deployment{
			ID:             depID,
			ApplicationID:  req.ApplicationID,
			VersionID:      latestVer.ID,
			Environment:    app.Environment,
			CommitSHA:      strings.TrimSpace(req.CommitSHA),
			TriggerSource:  "github_webhook",
			IdempotencyKey: strings.TrimSpace(req.IdempotencyKey),
			Status:         DeploymentQueued,
			TriggeredBy:    app.CreatedBy,
			StartedAt:      &startedAt,
		},
	)
	if err != nil {
		return github.TriggeredDeployment{}, err
	}

	return github.TriggeredDeployment{
		ApplicationID: dep.ApplicationID,
		DeploymentID:  dep.ID,
		Status:        string(dep.Status),
	}, nil
}

func (s *Service) GetDeployment(ctx context.Context, workspaceID, developerID, deploymentID string) (Deployment, error) {
	return s.repo.GetDeployment(ctx, workspaceID, developerID, deploymentID)
}

func (s *Service) ListDeployments(ctx context.Context, workspaceID, developerID, appID string) ([]Deployment, error) {
	return s.repo.ListDeployments(ctx, workspaceID, developerID, appID)
}

func (s *Service) ListDeploymentLogs(ctx context.Context, workspaceID, developerID, deploymentID string) ([]DeploymentLog, error) {
	return s.repo.ListDeploymentLogs(ctx, workspaceID, developerID, deploymentID)
}
