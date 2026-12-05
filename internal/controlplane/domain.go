package controlplane

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// NewID generates a cryptographically random prefixed identifier (e.g., app_..., ws_...).
func NewID(prefix string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return prefix + "_" + hex.EncodeToString(b[:]), nil
}

// --- Tenants, Developers & Membership ---

type WorkspaceRole string

const (
	RoleOwner     WorkspaceRole = "owner"
	RoleAdmin     WorkspaceRole = "admin"
	RoleDeveloper WorkspaceRole = "developer"
	RoleViewer    WorkspaceRole = "viewer"
)

type TenantQuotas struct {
	MaxApplications int     `json:"max_applications"`
	RequestsPerSec  float64 `json:"requests_per_sec"`
	BurstSize       int     `json:"burst_size"`
}

func DefaultTenantQuotas() TenantQuotas {
	return TenantQuotas{
		MaxApplications: 25,
		RequestsPerSec:  20.0,
		BurstSize:       40,
	}
}

type Developer struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Workspace struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	Slug      string       `json:"slug"`
	OwnerID   string       `json:"owner_id"`
	Quotas    TenantQuotas `json:"quotas"`
	CreatedAt time.Time    `json:"created_at"`
	UpdatedAt time.Time    `json:"updated_at"`
}

type WorkspaceMember struct {
	WorkspaceID string        `json:"workspace_id"`
	DeveloperID string        `json:"developer_id"`
	Role        WorkspaceRole `json:"role"`
	JoinedAt    time.Time     `json:"joined_at"`
}

type APIKey struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id"`
	DeveloperID string     `json:"developer_id"`
	KeyHash     string     `json:"-"`
	Prefix      string     `json:"prefix"`
	Scopes      []string   `json:"-"`
	RevokedAt   *time.Time `json:"-"`
	CreatedAt   time.Time  `json:"created_at"`
}

// --- Applications & Interoperability Lifecycle ---

type AppStatus string

const (
	AppStatusDraft      AppStatus = "draft"
	AppStatusConfigured AppStatus = "configured"
	AppStatusPublished  AppStatus = "published"
	AppStatusDisabled   AppStatus = "disabled"
)

type AppMemberRole string

const (
	AppRoleOwner      AppMemberRole = "owner"
	AppRoleMaintainer AppMemberRole = "maintainer"
	AppRoleViewer     AppMemberRole = "viewer"
)

type Application struct {
	ID          string    `json:"id"`
	WorkspaceID string    `json:"workspace_id"`
	CreatedBy   string    `json:"created_by"`
	Name        string    `json:"name"`
	Slug        string    `json:"slug"`
	Description string    `json:"description"`
	Environment string    `json:"environment"`
	Status      AppStatus `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type ApplicationFilter struct {
	OwnerID     string
	Environment string
	Status      AppStatus
}

type ApplicationMember struct {
	ApplicationID string        `json:"application_id"`
	DeveloperID   string        `json:"developer_id"`
	Role          AppMemberRole `json:"role"`
	AddedAt       time.Time     `json:"added_at"`
}

// ApplicationVersion stores immutable configuration and capability snapshots upon publication.
type ApplicationVersion struct {
	ID              string                      `json:"id"`
	WorkspaceID     string                      `json:"workspace_id,omitempty"`
	ApplicationID   string                      `json:"application_id"`
	VersionNumber   int                         `json:"version_number"`
	SemanticVersion string                      `json:"semantic_version"`
	SchemaVersion   string                      `json:"schema_version"`
	ManifestYAML    string                      `json:"manifest_yaml,omitempty"`
	Discovery       map[string]any              `json:"discovery,omitempty"`
	Interfaces      []any                       `json:"interfaces,omitempty"`
	Capabilities    []any                       `json:"capabilities,omitempty"`
	Snapshot        *ApplicationVersionSnapshot `json:"snapshot,omitempty"`
	PublishedBy     string                      `json:"published_by,omitempty"`
	CreatedBy       string                      `json:"created_by"`
	CreatedAt       time.Time                   `json:"created_at"`
}
