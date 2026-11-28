package github

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OAuthTokenResponse captures the access token returned by GitHub's OAuth token exchange.
type OAuthTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	Scope       string `json:"scope"`
}

// GitHubUser represents the authenticated GitHub user profile.
type GitHubUser struct {
	ID        int64  `json:"id"`
	Login     string `json:"login"`
	AvatarURL string `json:"avatar_url"`
}

// Client abstracts external calls to GitHub's OAuth and REST APIs.
type Client interface {
	ExchangeCode(ctx context.Context, clientID, clientSecret, code, redirectURI string) (OAuthTokenResponse, error)
	GetAuthenticatedUser(ctx context.Context, accessToken string) (GitHubUser, error)
	ListRepositories(ctx context.Context, accessToken string) ([]GitHubRepoInfo, error)
	GetRepository(ctx context.Context, accessToken, owner, repo string) (GitHubRepoInfo, error)
	ListBranches(ctx context.Context, accessToken, owner, repo string) ([]GitHubBranchInfo, error)
	CreateWebhook(ctx context.Context, accessToken, owner, repo, callbackURL, secret string) (int64, error)
	DeleteWebhook(ctx context.Context, accessToken, owner, repo string, webhookID int64) error
}

// HTTPClient implements Client against GitHub's HTTP endpoints.
type HTTPClient struct {
	httpClient   *http.Client
	oauthBaseURL string
	apiBaseURL   string
}

// NewHTTPClient creates a GitHub HTTP client with optional custom base URLs for testing.
func NewHTTPClient(oauthBaseURL, apiBaseURL string) *HTTPClient {
	if strings.TrimSpace(oauthBaseURL) == "" {
		oauthBaseURL = "https://github.com"
	}
	if strings.TrimSpace(apiBaseURL) == "" {
		apiBaseURL = "https://api.github.com"
	}
	return &HTTPClient{
		httpClient:   &http.Client{Timeout: 15 * time.Second},
		oauthBaseURL: strings.TrimRight(oauthBaseURL, "/"),
		apiBaseURL:   strings.TrimRight(apiBaseURL, "/"),
	}
}

func (c *HTTPClient) ExchangeCode(ctx context.Context, clientID, clientSecret, code, redirectURI string) (OAuthTokenResponse, error) {
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("code", code)
	if redirectURI != "" {
		form.Set("redirect_uri", redirectURI)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.oauthBaseURL+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return OAuthTokenResponse{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return OAuthTokenResponse{}, fmt.Errorf("%w: oauth token exchange failed: %v", ErrGitHubAPI, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return OAuthTokenResponse{}, fmt.Errorf("%w: read oauth response: %v", ErrGitHubAPI, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return OAuthTokenResponse{}, fmt.Errorf("%w: oauth endpoint returned HTTP %d", ErrGitHubAPI, resp.StatusCode)
	}

	var parsed struct {
		AccessToken      string `json:"access_token"`
		TokenType        string `json:"token_type"`
		Scope            string `json:"scope"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return OAuthTokenResponse{}, fmt.Errorf("%w: decode oauth response: %v", ErrGitHubAPI, err)
	}
	if parsed.Error != "" {
		return OAuthTokenResponse{}, fmt.Errorf("%w: %s (%s)", ErrGitHubAPI, parsed.Error, parsed.ErrorDescription)
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return OAuthTokenResponse{}, fmt.Errorf("%w: missing access_token in response", ErrGitHubAPI)
	}

	return OAuthTokenResponse{
		AccessToken: parsed.AccessToken,
		TokenType:   parsed.TokenType,
		Scope:       parsed.Scope,
	}, nil
}

func (c *HTTPClient) doGitHubJSON(ctx context.Context, method, path, accessToken string, reqBody any, out any) (int, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, err
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.apiBaseURL+path, bodyReader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "zel-control-plane")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("%w: %s %s: %v", ErrGitHubAPI, method, path, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("%w: read response body: %v", ErrGitHubAPI, err)
	}

	if resp.StatusCode == http.StatusNotFound {
		return resp.StatusCode, ErrNotFound
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return resp.StatusCode, fmt.Errorf("%w: github rejected access token (401)", ErrGitHubAPI)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%w: %s %s returned HTTP %d: %s", ErrGitHubAPI, method, path, resp.StatusCode, string(respBytes))
	}

	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%w: decode github json: %v", ErrGitHubAPI, err)
		}
	}
	return resp.StatusCode, nil
}

func (c *HTTPClient) GetAuthenticatedUser(ctx context.Context, accessToken string) (GitHubUser, error) {
	var user GitHubUser
	_, err := c.doGitHubJSON(ctx, http.MethodGet, "/user", accessToken, nil, &user)
	return user, err
}

func (c *HTTPClient) ListRepositories(ctx context.Context, accessToken string) ([]GitHubRepoInfo, error) {
	var rawRepos []struct {
		ID            int64  `json:"id"`
		Name          string `json:"name"`
		FullName      string `json:"full_name"`
		Private       bool   `json:"private"`
		DefaultBranch string `json:"default_branch"`
		HTMLURL       string `json:"html_url"`
	}
	_, err := c.doGitHubJSON(ctx, http.MethodGet, "/user/repos?per_page=100&sort=updated&affiliation=owner,collaborator,organization_member", accessToken, nil, &rawRepos)
	if err != nil {
		return nil, err
	}
	out := make([]GitHubRepoInfo, 0, len(rawRepos))
	for _, r := range rawRepos {
		out = append(out, GitHubRepoInfo{
			ID:            r.ID,
			Name:          r.Name,
			FullName:      r.FullName,
			Private:       r.Private,
			DefaultBranch: r.DefaultBranch,
			HTMLURL:       r.HTMLURL,
		})
	}
	return out, nil
}

func (c *HTTPClient) GetRepository(ctx context.Context, accessToken, owner, repo string) (GitHubRepoInfo, error) {
	var r struct {
		ID            int64  `json:"id"`
		Name          string `json:"name"`
		FullName      string `json:"full_name"`
		Private       bool   `json:"private"`
		DefaultBranch string `json:"default_branch"`
		HTMLURL       string `json:"html_url"`
	}
	path := fmt.Sprintf("/repos/%s/%s", url.PathEscape(owner), url.PathEscape(repo))
	if _, err := c.doGitHubJSON(ctx, http.MethodGet, path, accessToken, nil, &r); err != nil {
		return GitHubRepoInfo{}, err
	}
	return GitHubRepoInfo{
		ID:            r.ID,
		Name:          r.Name,
		FullName:      r.FullName,
		Private:       r.Private,
		DefaultBranch: r.DefaultBranch,
		HTMLURL:       r.HTMLURL,
	}, nil
}

func (c *HTTPClient) ListBranches(ctx context.Context, accessToken, owner, repo string) ([]GitHubBranchInfo, error) {
	var rawBranches []struct {
		Name      string `json:"name"`
		Protected bool   `json:"protected"`
		Commit    struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	path := fmt.Sprintf("/repos/%s/%s/branches?per_page=100", url.PathEscape(owner), url.PathEscape(repo))
	if _, err := c.doGitHubJSON(ctx, http.MethodGet, path, accessToken, nil, &rawBranches); err != nil {
		return nil, err
	}
	out := make([]GitHubBranchInfo, 0, len(rawBranches))
	for _, b := range rawBranches {
		out = append(out, GitHubBranchInfo{
			Name:      b.Name,
			CommitSHA: b.Commit.SHA,
			Protected: b.Protected,
		})
	}
	return out, nil
}

func (c *HTTPClient) CreateWebhook(ctx context.Context, accessToken, owner, repo, callbackURL, secret string) (int64, error) {
	payload := map[string]any{
		"name":   "web",
		"active": true,
		"events": []string{"push"},
		"config": map[string]any{
			"url":          callbackURL,
			"content_type": "json",
			"secret":       secret,
			"insecure_ssl": "0",
		},
	}
	var created struct {
		ID int64 `json:"id"`
	}
	path := fmt.Sprintf("/repos/%s/%s/hooks", url.PathEscape(owner), url.PathEscape(repo))
	if _, err := c.doGitHubJSON(ctx, http.MethodPost, path, accessToken, payload, &created); err != nil {
		return 0, err
	}
	return created.ID, nil
}

func (c *HTTPClient) DeleteWebhook(ctx context.Context, accessToken, owner, repo string, webhookID int64) error {
	path := fmt.Sprintf("/repos/%s/%s/hooks/%d", url.PathEscape(owner), url.PathEscape(repo), webhookID)
	status, err := c.doGitHubJSON(ctx, http.MethodDelete, path, accessToken, nil, nil)
	if status == http.StatusNotFound {
		// Hook was already removed on GitHub; treat deletion as idempotent.
		return nil
	}
	return err
}
