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

type Service struct {
	repo Repository
}

func NewService(repo Repository) *Service {
	return &Service{repo: repo}
}

func GenerateAPIKey() (rawKey string, keyHash string, prefix string, err error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", "", "", fmt.Errorf("generate api key bytes: %w", err)
	}
	secret := hex.EncodeToString(b)
	rawKey = "zel_live_" + secret
	prefix = rawKey[:16]
	keyHash = HashAPIKey(rawKey)

	return rawKey, keyHash, prefix, nil

}

func HashAPIKey(rawKey string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawKey)))
	return hex.EncodeToString(sum[:])
}

type RegisterDeveloperInput struct {
	Email         string `json:"email"`
	Name          string `json:"name"`
	WorkspaceName string `json:"workspace_name"`
	WorkspaceSlug string `json:"workspace_slug"`
}

type RegisterDeveloperOutput struct {
	Developer Developer `json:"developer"`
	Workspace Workspace `json:"workspace"`
	APIKey    string    `json:"api_key"`
	KeyPrefix string    `json:"key_prefix"`
}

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

	wsSlug := strings.TrimSpace(in.WorkspaceSlug)
	if wsSlug == "" {
		wsSlug = deriveDefaultSlug(email)
	}
	if !slugPattern.MatchString(wsSlug) {
		return RegisterDeveloperOutput{}, fmt.Errorf("%w: workspace_slug must be 40-50 lowercase alphanumeric characters or hypens", ErrInvalidInput)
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
		Quotas:    DefaultTenantQuota(),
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

func (s *Service) ResolveTenantAccess(ctx context.Context, rawKey, targetWorkspaceID, targetSlug string) (TenantContex, error) {
	if strings.TrimSpace(rawKey) == "" {
		return TenantContex{}, ErrUnauthorized
	}

	keyRecord, err := s.repo.GetAPIKeyByHash(ctx, HashAPIKey(rawKey))
	if err != nil {
		return TenantContex{}, ErrUnauthorized
	}

	activeWorkspaceId := keyRecord.WorkspaceID

	if targetSlug != "" {
		ws, err := s.repo.GetWorkspaceBySlug(ctx, targetSlug)
		if err != nil {
			return TenantContex{}, ErrNotFound
		}
		activeWorkspaceId = ws.ID
	} else if targetWorkspaceID != "" {
		activeWorkspaceId = targetWorkspaceID
	}

	member, err := s.repo.GetMembership(ctx, activeWorkspaceId, keyRecord.DeveloperID)
	if err != nil {
		return TenantContex{}, ErrNotFound
	}

	ws, err := s.repo.GetWorkspaceByID(ctx, activeWorkspaceId)
	if err != nil {
		return TenantContex{}, ErrNotFound
	}
	return TenantContex{
		DeveloperID: keyRecord.DeveloperID,
		WorkspaceID: ws.ID,
		Role:        member.Role,
		Quotas:      ws.Quotas,
	}, nil
}

func (s *Service) GetDeveloperProfile(ctx context.Context, requestedDevID string) (Developer, Workspace, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return Developer{}, Workspace{}, ErrUnauthorized
	}

	// Prevent one developer from querying another developer's profile by ID.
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

func (s *Service) OffboardWorkspace(ctx context.Context) error {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return ErrUnauthorized
	}

	// Only workspace owners can trigger destructive tenant offboarding.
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

// CreateApplication registers a new application inside the caller's active workspace,
// enforcing per-tenant application quotas.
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

	// Noisy-neighbor quota enforcement: block creation if tenant reached MaxApplications.
	currentCount, err := s.repo.CountApplication(ctx, tc.WorkspaceID)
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
		Status:      AppStatusDraft, // Aligns with PRD Section 6.4 lifecycle states
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if err := s.repo.CreateApplication(ctx, app); err != nil {
		return Application{}, err
	}

	return app, nil
}

// GetApplication retrieves a single application strictly scoped to the caller's workspace.
func (s *Service) GetApplication(ctx context.Context, appID string) (Application, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return Application{}, ErrUnauthorized
	}
	return s.repo.GetApplication(ctx, tc.WorkspaceID, appID)
}

// ListApplications returns all applications belonging to the caller's active workspace.
func (s *Service) ListApplications(ctx context.Context) ([]Application, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return nil, ErrUnauthorized
	}
	return s.repo.ListApplication(ctx, tc.WorkspaceID)
}

// UpdateApplicationInput uses pointer fields so PATCH requests only update supplied attributes.
type UpdateApplicationInput struct {
	Name        *string    `json:"name"`
	Description *string    `json:"description"`
	Environment *string    `json:"environment"`
	Status      *AppStatus `json:"status"`
}

// UpdateApplication modifies mutable metadata on an existing tenant-owned application.
func (s *Service) UpdateApplication(ctx context.Context, appID string, in UpdateApplicationInput) (Application, error) {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return Application{}, ErrUnauthorized
	}

	app, err := s.repo.GetApplication(ctx, tc.WorkspaceID, appID)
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

	if err := s.repo.UpdateApplication(ctx, app); err != nil {
		return Application{}, err
	}

	return app, nil
}

// DeleteApplication removes an application owned by the active workspace.
func (s *Service) DeleteApplication(ctx context.Context, appID string) error {
	tc, ok := TenantFromContext(ctx)
	if !ok {
		return ErrUnauthorized
	}

	if tc.Role != RoleOwner && tc.Role != RoleAdmin {
		return fmt.Errorf("%w: admin or owner role required to delete applications", ErrForbidden)
	}

	return s.repo.DeleteApplication(ctx, tc.WorkspaceID, appID)
}

func isValidEnvironment(env string) bool {
	return env == "development" || env == "staging" || env == "production"
}

func isValidAppStatus(status AppStatus) bool {
	switch status {
	case AppStatusDraft, APPStatusActive, AppStatusSuspended, AppStatusArchived:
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
	// Append 4 random hex characters so two developers with "alex@..." do not collide.
	suffix := make([]byte, 2)
	_, _ = rand.Read(suffix)
	return base + "-" + hex.EncodeToString(suffix)
}
