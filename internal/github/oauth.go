package github

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"zel/internal/crypto"
)

const defaultOAuthScopes = "repo,admin:repo_hook,read:user"

// Service coordinates GitHub OAuth, repository discovery, webhook lifecycle, and webhook ingestion.
type Service struct {
	store  *Store
	client Client
	cipher *crypto.Cipher
	cfg    Config
	trigger DeploymentTrigger
}

// NewService constructs a GitHub integration Service.
func NewService(store *Store, client Client, cipher *crypto.Cipher, cfg Config) *Service {
	if cfg.PublicBaseURL == "" {
		cfg.PublicBaseURL = "http://localhost:8080"
	}
	cfg.PublicBaseURL = strings.TrimRight(cfg.PublicBaseURL, "/")
	if cfg.OAuthBaseURL == "" {
		cfg.OAuthBaseURL = "https://github.com"
	}
	cfg.OAuthBaseURL = strings.TrimRight(cfg.OAuthBaseURL, "/")
	if len(cfg.StateSecret) == 0 {
		sum := sha256.Sum256([]byte("zel-dev-oauth-state-secret"))
		cfg.StateSecret = sum[:]
	}
	return &Service{
		store:  store,
		client: client,
		cipher: cipher,
		cfg:    cfg,
	}
}

type oauthStateClaims struct {
	WorkspaceID string `json:"ws"`
	DeveloperID string `json:"dev"`
	ExpiresAt   int64  `json:"exp"`
	Nonce       string `json:"nonce"`
}

func (s *Service) signState(workspaceID, developerID string, expiresAt time.Time) (string, error) {
	nonce, err := newPrefixedID("st")
	if err != nil {
		return "", err
	}
	claims := oauthStateClaims{
		WorkspaceID: workspaceID,
		DeveloperID: developerID,
		ExpiresAt:   expiresAt.Unix(),
		Nonce:       nonce,
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)

	mac := hmac.New(sha256.New, s.cfg.StateSecret)
	mac.Write([]byte(encodedPayload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return encodedPayload + "." + sig, nil
}

func (s *Service) verifyState(rawState string) (oauthStateClaims, error) {
	parts := strings.Split(strings.TrimSpace(rawState), ".")
	if len(parts) != 2 {
		return oauthStateClaims{}, ErrInvalidOAuthState
	}

	mac := hmac.New(sha256.New, s.cfg.StateSecret)
	mac.Write([]byte(parts[0]))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(parts[1]), []byte(expectedSig)) {
		return oauthStateClaims{}, ErrInvalidOAuthState
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return oauthStateClaims{}, ErrInvalidOAuthState
	}
	var claims oauthStateClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return oauthStateClaims{}, ErrInvalidOAuthState
	}
	if claims.WorkspaceID == "" || claims.DeveloperID == "" || time.Now().Unix() > claims.ExpiresAt {
		return oauthStateClaims{}, ErrInvalidOAuthState
	}
	return claims, nil
}

// BuildAuthorizeURL generates a signed GitHub OAuth consent URL for the caller's workspace.
func (s *Service) BuildAuthorizeURL(workspaceID, developerID string) (AuthorizeResponse, error) {
	if strings.TrimSpace(s.cfg.ClientID) == "" {
		return AuthorizeResponse{}, fmt.Errorf("%w: ZEL_GITHUB_CLIENT_ID is not configured on the server", ErrInvalidInput)
	}
	expiresAt := time.Now().UTC().Add(15 * time.Minute)
	state, err := s.signState(workspaceID, developerID, expiresAt)
	if err != nil {
		return AuthorizeResponse{}, err
	}

	redirectURI := s.cfg.PublicBaseURL + "/v1/github/callback"
	q := url.Values{}
	q.Set("client_id", s.cfg.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", defaultOAuthScopes)
	q.Set("state", state)

	return AuthorizeResponse{
		AuthorizeURL: s.cfg.OAuthBaseURL + "/login/oauth/authorize?" + q.Encode(),
		State:        state,
		ExpiresAt:    expiresAt,
	}, nil
}

// CompleteOAuthCallback verifies state, exchanges the authorization code for an access token,
// fetches the GitHub user profile, and persists the encrypted token for the workspace.
func (s *Service) CompleteOAuthCallback(ctx context.Context, code, rawState string) (GitHubConnection, error) {
	if strings.TrimSpace(code) == "" {
		return GitHubConnection{}, fmt.Errorf("%w: missing oauth authorization code", ErrInvalidInput)
	}
	claims, err := s.verifyState(rawState)
	if err != nil {
		return GitHubConnection{}, err
	}

	redirectURI := s.cfg.PublicBaseURL + "/v1/github/callback"
	tokenResp, err := s.client.ExchangeCode(ctx, s.cfg.ClientID, s.cfg.ClientSecret, strings.TrimSpace(code), redirectURI)
	if err != nil {
		return GitHubConnection{}, err
	}

	ghUser, err := s.client.GetAuthenticatedUser(ctx, tokenResp.AccessToken)
	if err != nil {
		return GitHubConnection{}, err
	}

	encryptedToken, err := s.cipher.EncryptString(tokenResp.AccessToken)
	if err != nil {
		return GitHubConnection{}, fmt.Errorf("encrypt github access token: %w", err)
	}

	connID, err := newPrefixedID("ghc")
	if err != nil {
		return GitHubConnection{}, err
	}

	return s.store.UpsertGitHubConnection(ctx, GitHubConnection{
		ID:                   connID,
		WorkspaceID:          claims.WorkspaceID,
		ConnectedBy:          claims.DeveloperID,
		GitHubUserID:         ghUser.ID,
		GitHubLogin:          ghUser.Login,
		AvatarURL:            ghUser.AvatarURL,
		Scopes:               tokenResp.Scope,
		AccessTokenEncrypted: encryptedToken,
	})
}

func (s *Service) decryptedWorkspaceToken(ctx context.Context, workspaceID string) (GitHubConnection, string, error) {
	conn, err := s.store.GetGitHubConnectionByWorkspace(ctx, workspaceID)
	if err != nil {
		return GitHubConnection{}, "", err
	}
	plainToken, err := s.cipher.DecryptString(conn.AccessTokenEncrypted)
	if err != nil {
		return GitHubConnection{}, "", fmt.Errorf("decrypt github access token: %w", err)
	}
	return conn, plainToken, nil
}

// GetConnectionStatus returns the workspace's active GitHub connection metadata (without secret token).
func (s *Service) GetConnectionStatus(ctx context.Context, workspaceID string) (GitHubConnection, error) {
	return s.store.GetGitHubConnectionByWorkspace(ctx, workspaceID)
}

// ListRepositories returns repositories accessible via the workspace's authorized GitHub account.
func (s *Service) ListRepositories(ctx context.Context, workspaceID string) ([]GitHubRepoInfo, error) {
	_, token, err := s.decryptedWorkspaceToken(ctx, workspaceID)
	if err != nil {
		return nil, err
	}
	return s.client.ListRepositories(ctx, token)
}

// ListBranches returns branches for a repository accessible via the workspace's GitHub connection.
func (s *Service) ListBranches(ctx context.Context, workspaceID, owner, repo string) ([]GitHubBranchInfo, error) {
	if strings.TrimSpace(owner) == "" || strings.TrimSpace(repo) == "" {
		return nil, fmt.Errorf("%w: owner and repo are required", ErrInvalidInput)
	}
	_, token, err := s.decryptedWorkspaceToken(ctx, workspaceID)
	if err != nil {
		return nil, err
	}
	return s.client.ListBranches(ctx, token, strings.TrimSpace(owner), strings.TrimSpace(repo))
}
