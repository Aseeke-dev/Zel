package controlplane

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// NewID generates a Stripe-style prefixed opaque Identifier (e.g., "app-9f821"...)

func NewID(prefix string) (string, error) {
	b := make([]byte, 12)

	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random id: %w", err)
	}
	return prefix + "_" + hex.EncodeToString(b), nil
}

// AppStatus represents the lifecycle state of an application (distinct from deployment state).
type AppStatus string

const (
	AppStatusDraft     AppStatus = "draft"
	APPStatusActive    AppStatus = "active"
	AppStatusSuspended AppStatus = "suspended"
	AppStatusArchived  AppStatus = "archived"
)

// MemberRole defines RBAC permissions within a tenant workspace.
type MemberRole string

const (
	RoleOwner  MemberRole = "owner"
	RoleAdmin  MemberRole = "admin"
	RoleMember MemberRole = "member"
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
	RequestsPerSec  float64 `json:"request_per_sec"`
	BurstSize       int     `json:"burst_size"`
}

// DefaultTenantQuotas returns safe baseline limits for newly onboarded tenants.

func DefaultTenantQuota() TenantQuotas {
	return TenantQuotas{
		MaxApplications: 5,
		RequestsPerSec:  10,
		BurstSize:       20,
	}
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
	KeyHash     string    `json:"key_hash"`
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
