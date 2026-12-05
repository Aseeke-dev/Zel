package gateway

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"zel/internal/capability"
)

type ExecutionMode string

const (
	ModeLive ExecutionMode = "live"
	ModeTest ExecutionMode = "test"
)

type ExecutionStatus string

const (
	StatusPendingConfirmation ExecutionStatus = "pending_confirmation"
	StatusSucceeded           ExecutionStatus = "succeeded"
	StatusFailed              ExecutionStatus = "failed"
	StatusDenied              ExecutionStatus = "denied"
	StatusTimedOut            ExecutionStatus = "timed_out"
)

var (
	ErrNotFound            = errors.New("gateway: resource not found")
	ErrCapabilityNotFound  = errors.New("gateway: capability not found")
	ErrApplicationNotFound = errors.New("gateway: application not found")
	ErrForbidden           = errors.New("gateway: forbidden")
	ErrNotPublished        = errors.New("gateway: application is not published")
	ErrCapabilityDisabled  = errors.New("gateway: capability is disabled")
	ErrConnectionMissing   = errors.New("gateway: upstream connection is not configured")
	ErrCredentialRevoked   = errors.New("gateway: upstream credential has been revoked")
	ErrInvalidInput        = errors.New("gateway: invalid input")
	ErrRateLimited         = errors.New("gateway: rate limit exceeded")
	ErrInsufficientScope   = errors.New("gateway: insufficient scope")
	ErrInvalidConfirmation = errors.New("gateway: invalid confirmation")
)

// NewExecutionID generates a prefixed correlation identifier (exec_<24 hex chars>).
func NewExecutionID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate execution id: %w", err)
	}
	return "exec_" + hex.EncodeToString(b), nil
}

// ResolveRequest identifies a capability either by canonical ID (cap_...)
// or by (ApplicationSlug, CapabilityName).
type ResolveRequest struct {
	WorkspaceID     string
	CapabilityID    string
	ApplicationSlug string
	CapabilityName  string
	Mode            ExecutionMode
}

// ResolvedConnection holds the non-secret upstream routing configuration
// needed by protocol adapters and the Vault resolver.
type ResolvedConnection struct {
	ID           string         `json:"id"`
	Protocol     string         `json:"protocol"`
	Transport    string         `json:"transport"`
	BaseURL      string         `json:"base_url"`
	NetworkMode  string         `json:"network_mode"`
	AuthType     string         `json:"auth_type"`
	AuthConfig   map[string]any `json:"auth_config,omitempty"`
	CredentialID *string        `json:"credential_id,omitempty"`
	HealthStatus string         `json:"health_status"`
}

// ResolvedTarget contains everything required to validate and route a capability call.
type ResolvedTarget struct {
	WorkspaceID     string
	ApplicationID   string
	ApplicationName string
	ApplicationSlug string
	AppStatus       string
	VersionID       *string
	VersionNumber   *int
	Mode            ExecutionMode
	Capability      capability.CanonicalCapability
	Connection      ResolvedConnection
}

// ExecutionRecord mirrors a row in the PostgreSQL `executions` table.
type ExecutionRecord struct {
	ID                    string          `json:"id"`
	WorkspaceID           string          `json:"workspace_id"`
	ApplicationID         string          `json:"application_id"`
	VersionID             *string         `json:"version_id,omitempty"`
	CapabilityID          string          `json:"capability_id"`
	RequestID             string          `json:"request_id"`
	ActorType             string          `json:"actor_type"`
	ActorID               string          `json:"actor_id"`
	PrincipalID           *string         `json:"principal_id,omitempty"`
	Mode                  ExecutionMode   `json:"mode"`
	Status                ExecutionStatus `json:"status"`
	ConfirmationTokenHash *string         `json:"-"`
	Arguments             map[string]any  `json:"arguments,omitempty"`
	ConfirmationExpiresAt *time.Time      `json:"confirmation_expires_at,omitempty"`
	UpstreamStatusCode    *int            `json:"upstream_status_code,omitempty"`
	LatencyMs             int64           `json:"latency_ms"`
	ErrorCode             *string         `json:"error_code,omitempty"`
	ErrorMessage          *string         `json:"error_message,omitempty"`
	CreatedAt             time.Time       `json:"created_at"`
	CompletedAt           *time.Time      `json:"completed_at,omitempty"`
}

// ListExecutionsFilter narrows execution history queries within a workspace.
type ListExecutionsFilter struct {
	ApplicationID string
	CapabilityID  string
	Status        ExecutionStatus
	Mode          ExecutionMode
	ActorType     string
	ActorID       string
	Limit         int
	Offset        int
}
