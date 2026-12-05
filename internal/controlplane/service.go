package controlplane

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"zel/internal/netguard"
	"zel/internal/vault"

	"github.com/jackc/pgx/v5/pgxpool"
)

var slugRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$`)

// Service coordinates tenant isolation, quotas, application lifecycle, and capability versioning.
type Service struct {
	repo    Repository
	vault   *vault.Service
	netOpts netguard.Options
	pool    *pgxpool.Pool
}

// NewService constructs a control plane Service backed by Repository.
func NewService(repo any) *Service {
	s := &Service{}
	if p, ok := repo.(*pgxpool.Pool); ok {
		postgresStore := NewPostgresStore(p)
		s.repo = postgresStore
		s.pool = p
	}
	if r, ok := repo.(Repository); ok {
		s.repo = r
	}
	if pg, ok := repo.(*PostgresStore); ok {
		s.pool = pg.pool
	}
	return s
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
	if slug == "" {
		slug = strings.ToLower(strings.TrimSpace(wsName))
	}
	slug = strings.NewReplacer(" ", "-", "_", "-").Replace(slug)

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
	dev, workspace, member, _, err := s.AuthenticateTokenWithAPIKey(ctx, rawToken, requestedWorkspaceID, requestedWorkspaceSlug)
	return dev, workspace, member, err
}

// AuthenticateTokenWithAPIKey also returns the validated key metadata needed by
// downstream policy enforcement.
func (s *Service) AuthenticateTokenWithAPIKey(ctx context.Context, rawToken, requestedWorkspaceID, requestedWorkspaceSlug string) (Developer, Workspace, WorkspaceMember, APIKey, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return Developer{}, Workspace{}, WorkspaceMember{}, APIKey{}, ErrUnauthorized
	}

	key, err := s.repo.GetAPIKeyByHash(ctx, HashAPIKey(rawToken))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Developer{}, Workspace{}, WorkspaceMember{}, APIKey{}, ErrUnauthorized
		}
		return Developer{}, Workspace{}, WorkspaceMember{}, APIKey{}, err
	}
	if key.RevokedAt != nil {
		return Developer{}, Workspace{}, WorkspaceMember{}, APIKey{}, ErrUnauthorized
	}

	dev, err := s.repo.GetDeveloperByID(ctx, key.DeveloperID)
	if err != nil {
		return Developer{}, Workspace{}, WorkspaceMember{}, APIKey{}, err
	}

	targetWorkspaceID := key.WorkspaceID
	if requestedWorkspaceSlug != "" {
		wsBySlug, err := s.repo.GetWorkspaceBySlug(ctx, requestedWorkspaceSlug)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return Developer{}, Workspace{}, WorkspaceMember{}, APIKey{}, ErrForbidden
			}
			return Developer{}, Workspace{}, WorkspaceMember{}, APIKey{}, err
		}
		targetWorkspaceID = wsBySlug.ID
	} else if requestedWorkspaceID != "" {
		targetWorkspaceID = strings.TrimSpace(requestedWorkspaceID)
	}

	member, err := s.repo.GetWorkspaceMembership(ctx, targetWorkspaceID, dev.ID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Developer{}, Workspace{}, WorkspaceMember{}, APIKey{}, ErrForbidden
		}
		return Developer{}, Workspace{}, WorkspaceMember{}, APIKey{}, err
	}

	ws, err := s.repo.GetWorkspaceByID(ctx, targetWorkspaceID)
	if err != nil {
		return Developer{}, Workspace{}, WorkspaceMember{}, APIKey{}, err
	}

	return dev, ws, member, key, nil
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

// --- Applications CRUD & Interoperability Lifecycle ---

type CreateApplicationInput struct {
	Name        string `json:"name"`
	Slug        string `json:"slug,omitempty"`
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
		env = "production"
	}
	if env != "development" && env != "staging" && env != "production" {
		return Application{}, fmt.Errorf("%w: environment must be development, staging, or production", ErrInvalidInput)
	}

	ws, err := s.repo.GetWorkspaceByID(ctx, workspaceID)
	if err != nil {
		return Application{}, err
	}
	if ws.ID == "" {
		return Application{}, ErrNotFound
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
	slug := strings.ToLower(strings.TrimSpace(in.Slug))
	if slug == "" {
		slug = strings.ToLower(strings.TrimSpace(name))
	}
	slug = strings.NewReplacer(" ", "-", "_", "-").Replace(slug)

	app := Application{
		ID:          appID,
		WorkspaceID: workspaceID,
		CreatedBy:   developerID,
		Name:        name,
		Slug:        slug,
		Description: strings.TrimSpace(in.Description),
		Environment: env,
		Status:      AppStatusDraft,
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

type LifecycleStateView struct {
	ApplicationID     string      `json:"application_id"`
	Status            AppStatus   `json:"status"`
	AllowedNextStates []AppStatus `json:"allowed_next_states"`
	UpdatedAt         time.Time   `json:"updated_at"`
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

// --- Application Version Snapshots ---

type CreateVersionInput struct {
	SemanticVersion string `json:"semantic_version"`
	SchemaVersion   string `json:"schema_version"`
	ManifestYAML    string `json:"manifest_yaml"`
}

func (s *Service) CreateApplicationVersion(ctx context.Context, workspaceID, developerID, appID string, in CreateVersionInput) (ApplicationVersion, error) {
	semVer := strings.TrimSpace(in.SemanticVersion)
	if semVer == "" {
		semVer = "1.0.0"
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
		Discovery:       map[string]any{},
		Interfaces:      []any{},
		Capabilities:    []any{},
		CreatedBy:       developerID,
		CreatedAt:       time.Now().UTC(),
	}
	return s.repo.CreateApplicationVersion(ctx, workspaceID, developerID, ver)
}

func (s *Service) GetApplicationVersion(ctx context.Context, workspaceID, developerID, appID, versionID string) (ApplicationVersion, error) {
	return s.repo.GetApplicationVersion(ctx, workspaceID, developerID, appID, versionID)
}

func (s *Service) ListApplicationVersions(ctx context.Context, workspaceID, developerID, appID string) ([]ApplicationVersion, error) {
	if pg, ok := s.repo.(*PostgresStore); ok {
		if err := pg.EnsureGovernanceSchema(ctx); err != nil {
			return nil, err
		}
	}
	return s.repo.ListApplicationVersions(ctx, workspaceID, developerID, appID)
}
