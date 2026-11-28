package github

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrInvalidInput            = errors.New("invalid input")
	ErrUnauthorized            = errors.New("unauthorized")
	ErrForbidden               = errors.New("insufficient permissions for this operation")
	ErrNotFound                = errors.New("resource not found")
	ErrGitHubNotConnected      = errors.New("github account is not connected for this workspace")
	ErrRepositoryAlreadyLinked = errors.New("application already has a connected repository; disconnect it first")
	ErrInvalidOAuthState       = errors.New("invalid or expired github oauth state")
	ErrGitHubAPI               = errors.New("github api request failed")
)

// Config holds GitHub OAuth app credentials and Zel's public callback URLs.
type Config struct {
	ClientID      string
	ClientSecret  string
	PublicBaseURL string
	StateSecret   []byte
	OAuthBaseURL  string // Defaults to "https://github.com"
	APIBaseURL    string // Defaults to "https://api.github.com"
}

// GitHubConnection represents an authorized GitHub account linked to a workspace.
type GitHubConnection struct {
	ID           string    `json:"id"`
	WorkspaceID  string    `json:"workspace_id"`
	ConnectedBy  string    `json:"connected_by"`
	GitHubUserID int64     `json:"github_user_id"`
	GitHubLogin  string    `json:"github_login"`
	AvatarURL    string    `json:"avatar_url,omitempty"`
	Scopes       string    `json:"scopes"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`

	AccessTokenEncrypted string `json:"-"`
}

// ApplicationRepository binds an application to a GitHub repository and deployment branch.
type ApplicationRepository struct {
	ID                 string    `json:"id"`
	ApplicationID      string    `json:"application_id"`
	WorkspaceID        string    `json:"workspace_id"`
	GitHubConnectionID string    `json:"github_connection_id"`
	RepoID             int64     `json:"repo_id"`
	RepoFullName       string    `json:"repo_full_name"`
	DefaultBranch      string    `json:"default_branch"`
	DeployBranch       string    `json:"deploy_branch"`
	RootDirectory      string    `json:"root_directory"`
	AutoDeployEnabled  bool      `json:"auto_deploy_enabled"`
	WebhookID          int64     `json:"webhook_id"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`

	WebhookSecretEncrypted string `json:"-"`
}

// GitHubRepoInfo describes a repository returned from the GitHub API for developer selection.
type GitHubRepoInfo struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	Private       bool   `json:"private"`
	DefaultBranch string `json:"default_branch"`
	HTMLURL       string `json:"html_url"`
}

// GitHubBranchInfo describes a branch returned from the GitHub API.
type GitHubBranchInfo struct {
	Name      string `json:"name"`
	CommitSHA string `json:"commit_sha"`
	Protected bool   `json:"protected"`
}

// AuthorizeResponse contains the GitHub OAuth consent URL and signed state token.
type AuthorizeResponse struct {
	AuthorizeURL string    `json:"authorize_url"`
	State        string    `json:"state"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// ConnectRepositoryInput configures the GitHub repository bound to an application.
type ConnectRepositoryInput struct {
	RepoFullName      string `json:"repo_full_name"`
	DeployBranch      string `json:"deploy_branch"`
	RootDirectory     string `json:"root_directory"`
	AutoDeployEnabled *bool  `json:"auto_deploy_enabled,omitempty"`
}

// UpdateRepositoryInput updates branch, directory, or auto-deploy settings on a bound repo.
type UpdateRepositoryInput struct {
	DeployBranch      *string `json:"deploy_branch,omitempty"`
	RootDirectory     *string `json:"root_directory,omitempty"`
	AutoDeployEnabled *bool   `json:"auto_deploy_enabled,omitempty"`
}

func newPrefixedID(prefix string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return prefix + "_" + hex.EncodeToString(b[:]), nil
}

func generateWebhookSecret() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate webhook secret: %w", err)
	}
	return "whsec_" + hex.EncodeToString(b[:]), nil
}

func splitRepoFullName(fullName string) (owner, repo string, err error) {
	cleaned := strings.TrimSpace(fullName)
	parts := strings.Split(cleaned, "/")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", "", fmt.Errorf("%w: repo_full_name must be in 'owner/repo' format", ErrInvalidInput)
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), nil
}

func normalizeRootDirectory(raw string) string {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(trimmed, "./")
	trimmed = strings.Trim(trimmed, "/")
	if trimmed == "" || trimmed == "." {
		return "."
	}
	return trimmed
}
