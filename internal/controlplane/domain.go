package controlplane

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"zel/pkg/manifest"
)

// NewID generates a Stripe-style prefixed opaque identifier (e.g., "app_9f82c1...").
func NewID(prefix string) (string, error) {
	b := make([]byte, 12) // 96 bits of cryptographic randomness
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random id: %w", err)
	}
	return prefix + "_" + hex.EncodeToString(b), nil
}

// AppStatus represents the explicit lifecycle state of an application.
type AppStatus string

const (
	AppStatusCreated            AppStatus = "created"
	AppStatusConfigured         AppStatus = "configured"
	AppStatusReadyForDeployment AppStatus = "ready_for_deployment"
	AppStatusDeployed           AppStatus = "deployed"
	AppStatusFailed             AppStatus = "failed"
	AppStatusSuspended          AppStatus = "suspended"
	AppStatusDeleted            AppStatus = "deleted"
)

// MemberRole defines RBAC permissions at the tenant Workspace level.
type MemberRole string

const (
	RoleOwner  MemberRole = "owner"
	RoleAdmin  MemberRole = "admin"
	RoleMember MemberRole = "member"
)

// AppMemberRole defines fine-grained RBAC permissions on an individual Application.
type AppMemberRole string

const (
	AppRoleOwner      AppMemberRole = "owner"
	AppRoleMaintainer AppMemberRole = "maintainer"
	AppRoleViewer     AppMemberRole = "viewer"
)

// ComponentType identifies an independently managed part of a logical application.
type ComponentType string

const (
	ComponentCompute  ComponentType = "compute"
	ComponentBackend  ComponentType = "backend"
	ComponentDatabase ComponentType = "database"
	ComponentStorage  ComponentType = "storage"
	ComponentWorker   ComponentType = "worker"
)

// DeploymentStatus represents the explicit state machine of a deployment attempt.
type DeploymentStatus string

const (
	DeploymentQueued       DeploymentStatus = "queued"
	DeploymentValidating   DeploymentStatus = "validating"
	DeploymentProvisioning DeploymentStatus = "provisioning"
	DeploymentDeploying    DeploymentStatus = "deploying"
	DeploymentHealthCheck  DeploymentStatus = "health_check"
	DeploymentReady        DeploymentStatus = "ready"
	DeploymentFailed       DeploymentStatus = "failed"
	DeploymentCancelling   DeploymentStatus = "cancelling"
	DeploymentCancelled    DeploymentStatus = "cancelled"
	DeploymentDeleting     DeploymentStatus = "deleting"
)

// Developer represents an individual developer account on Zel.
type Developer struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TenantQuotas enforces noisy-neighbor resource boundaries per workspace.
type TenantQuotas struct {
	MaxApplications int     `json:"max_applications"`
	RequestsPerSec  float64 `json:"requests_per_sec"`
	BurstSize       int     `json:"burst_size"`
}

// DefaultTenantQuotas returns safe baseline limits for newly onboarded tenants.
func DefaultTenantQuotas() TenantQuotas {
	return TenantQuotas{
		MaxApplications: 5,
		RequestsPerSec:  10.0,
		BurstSize:       20,
	}
}

// Workspace is the primary multi-tenant isolation and quota boundary.
type Workspace struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	Slug      string       `json:"slug"`
	OwnerID   string       `json:"owner_id"`
	Quotas    TenantQuotas `json:"quotas"`
	CreatedAt time.Time    `json:"created_at"`
	UpdatedAt time.Time    `json:"updated_at"`
}

// WorkspaceMember links a Developer to a Workspace with a workspace-level role.
type WorkspaceMember struct {
	WorkspaceID string     `json:"workspace_id"`
	DeveloperID string     `json:"developer_id"`
	Role        MemberRole `json:"role"`
	JoinedAt    time.Time  `json:"joined_at"`
}

// APIKey authenticates CLI/API requests and binds them to a Developer + Workspace.
type APIKey struct {
	ID          string    `json:"id"`
	WorkspaceID string    `json:"workspace_id"`
	DeveloperID string    `json:"developer_id"`
	KeyHash     string    `json:"-"`
	Prefix      string    `json:"prefix"`
	CreatedAt   time.Time `json:"created_at"`
}

// Application is a logical grouping of components owned by a single Workspace.
type Application struct {
	ID          string    `json:"id"`
	WorkspaceID string    `json:"workspace_id"`
	CreatedBy   string    `json:"created_by"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Environment string    `json:"environment"`
	Status      AppStatus `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ApplicationMember tracks application-level ownership and collaborator access.
type ApplicationMember struct {
	ApplicationID string        `json:"application_id"`
	DeveloperID   string        `json:"developer_id"`
	Role          AppMemberRole `json:"role"`
	AddedAt       time.Time     `json:"added_at"`
}

// ApplicationVersion stores an immutable configuration and manifest snapshot.
type ApplicationVersion struct {
	ID              string                    `json:"id"`
	ApplicationID   string                    `json:"application_id"`
	VersionNumber   int                       `json:"version_number"`
	SemanticVersion string                    `json:"semantic_version"`
	SchemaVersion   string                    `json:"schema_version"`
	ManifestYAML    string                    `json:"manifest_yaml,omitempty"`
	Discovery       manifest.DiscoverySpec    `json:"discovery"`
	Interfaces      []manifest.InterfaceSpec  `json:"interfaces"`
	Capabilities    []manifest.CapabilitySpec `json:"capabilities"`
	CreatedBy       string                    `json:"created_by"`
	CreatedAt       time.Time                 `json:"created_at"`
}

// ApplicationComponent represents an independently managed resource (compute, database, storage, worker)
// bound to a specific immutable application version.
type ApplicationComponent struct {
	ID              string         `json:"id"`
	ApplicationID   string         `json:"application_id"`
	VersionID       string         `json:"version_id"`
	Name            string         `json:"name"`
	ComponentType   ComponentType  `json:"component_type"`
	Runtime         string         `json:"runtime"`
	Framework       string         `json:"framework"`
	Config          map[string]any `json:"config"`
	ProviderBinding map[string]any `json:"provider_binding"`
	Status          string         `json:"status"`
	CreatedAt       time.Time      `json:"created_at"`
}

// Deployment tracks an asynchronous attempt to provision and run an ApplicationVersion.
type Deployment struct {
	ID             string           `json:"id"`
	ApplicationID  string           `json:"application_id"`
	WorkspaceID    string           `json:"workspace_id"`
	VersionID      string           `json:"version_id"`
	TriggeredBy    string           `json:"triggered_by"`
	Environment    string           `json:"environment"`
	Status         DeploymentStatus `json:"status"`
	CommitSHA      string           `json:"commit_sha,omitempty"`
	TriggerSource  string           `json:"trigger_source"`
	IdempotencyKey string           `json:"-"`
	ErrorMessage   string           `json:"error_message,omitempty"`
	StartedAt      *time.Time       `json:"started_at,omitempty"`
	FinishedAt     *time.Time       `json:"finished_at,omitempty"`
	CreatedAt      time.Time        `json:"created_at"`
	UpdatedAt      time.Time        `json:"updated_at"`
}

// ApplicationFilter defines optional query parameters for listing tenant applications.
type ApplicationFilter struct {
	OwnerID     string    // When set, returns only apps where OwnerID has role 'owner'
	Environment string    // Optional filter: development, staging, production
	Status      AppStatus // Optional filter: created, configured, ready_for_deployment, deployed, failed, suspended, deleted
}

// DeploymentJobStatus tracks the execution state of an asynchronous queue item.
type DeploymentJobStatus string

const (
	JobStatusPending   DeploymentJobStatus = "pending"
	JobStatusRunning   DeploymentJobStatus = "running"
	JobStatusCompleted DeploymentJobStatus = "completed"
	JobStatusFailed    DeploymentJobStatus = "failed"
)

// DeploymentJob represents a durable background work item processed by a DeploymentWorker.
type DeploymentJob struct {
	ID             string              `json:"id"`
	DeploymentID   string              `json:"deployment_id"`
	ApplicationID  string              `json:"application_id"`
	VersionID      string              `json:"version_id"`
	Status         DeploymentJobStatus `json:"status"`
	Attempts       int                 `json:"attempts"`
	MaxAttempts    int                 `json:"max_attempts"`
	LockedBy       string              `json:"locked_by,omitempty"`
	LeaseExpiresAt *time.Time          `json:"lease_expires_at,omitempty"`
	LastError      string              `json:"last_error,omitempty"`
	CreatedAt      time.Time           `json:"created_at"`
	UpdatedAt      time.Time           `json:"updated_at"`
	CompletedAt    *time.Time          `json:"completed_at,omitempty"`
}

// DeploymentLog records a chronological diagnostic entry emitted during deployment execution.
type DeploymentLog struct {
	ID            string    `json:"id"`
	DeploymentID  string    `json:"deployment_id"`
	ApplicationID string    `json:"application_id"`
	Level         string    `json:"level"`
	Stage         string    `json:"stage"`
	Message       string    `json:"message"`
	CreatedAt     time.Time `json:"created_at"`
}

type CreateDeploymentInput struct {
	VersionID      string `json:"version_id"`
	Environment    string `json:"environment"`
	CommitSHA      string `json:"commit_sha,omitempty"`
	TriggerSource  string `json:"-"`
	IdempotencyKey string `json:"-"`
}
