package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"zel/internal/netguard"
	"zel/internal/redact"
	"zel/internal/vault"
)

const (
	oauthRefreshSafetyWindow = 30 * time.Second
	defaultOAuthTokenTTL     = 5 * time.Minute
	maxOAuthResponseBytes    = 256 << 10 // 256 KiB
)

type cachedOAuthToken struct {
	accessToken string
	fingerprint string
	expiresAt   time.Time
}

// AuthInjector consolidates upstream credential injection across REST and MCP adapters,
// including netguard-validated OAuth2 client-credentials token exchange and caching.
type AuthInjector struct {
	mu          sync.Mutex
	oauthTokens map[string]cachedOAuthToken
	httpClient  *http.Client
	nowFn       func() time.Time
	validateURL func(ctx context.Context, rawURL string) error
}

func NewAuthInjector() *AuthInjector {
	return &AuthInjector{
		oauthTokens: make(map[string]cachedOAuthToken),
		httpClient:  netguard.NewSafeHTTPClient(netguard.Options{}, 10*time.Second),
		nowFn:       time.Now,
		validateURL: func(ctx context.Context, rawURL string) error {
			_, err := netguard.ValidateOutboundURL(ctx, rawURL, netguard.Options{})
			return err
		},
	}
}

// NewAuthInjectorWithClient allows injecting a custom HTTP client and URL validator in unit tests.
func NewAuthInjectorWithClient(client *http.Client, validateFn func(ctx context.Context, rawURL string) error) *AuthInjector {
	inj := NewAuthInjector()
	if client != nil {
		inj.httpClient = client
	}
	if validateFn != nil {
		inj.validateURL = validateFn
	}
	return inj
}

// InvalidateOAuthToken evicts any cached OAuth2 access token for (workspaceID, credentialID).
func (a *AuthInjector) InvalidateOAuthToken(workspaceID, credentialID string) {
	if a == nil || workspaceID == "" || credentialID == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.oauthTokens, workspaceID+":"+credentialID)
}

// InjectRequest attaches the upstream authentication header or query parameter onto req
// and returns the list of active secret strings (including any exchanged OAuth access token)
// so callers can scrub diagnostics if the upstream call fails.
func (a *AuthInjector) InjectRequest(
	ctx context.Context,
	req *http.Request,
	conn ResolvedConnection,
	cred vault.DecryptedCredential,
) ([]string, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: nil outbound http request", ErrInvalidInput)
	}

	secrets := ExtractSecretValues(cred)
	authType := strings.ToLower(strings.TrimSpace(conn.AuthType))
	if authType == "" || authType == "none" {
		return secrets, nil
	}

	switch authType {
	case "api_key":
		apiKey := strings.TrimSpace(cred.Payload.APIKey)
		if apiKey == "" {
			apiKey = strings.TrimSpace(cred.Payload.Token)
		}
		if apiKey == "" {
			return secrets, fmt.Errorf("%w: missing api_key secret material", ErrConnectionMissing)
		}

		location := strings.ToLower(strings.TrimSpace(configString(conn.AuthConfig, "in")))
		queryParam := firstNonEmpty(configString(conn.AuthConfig, "query_param"), cred.Payload.QueryParam)
		headerName := firstNonEmpty(configString(conn.AuthConfig, "header_name"), cred.Payload.HeaderName)

		if location == "query" || (location == "" && queryParam != "" && headerName == "") {
			if queryParam == "" {
				queryParam = "api_key"
			}
			q := req.URL.Query()
			q.Set(queryParam, apiKey)
			req.URL.RawQuery = q.Encode()
		} else {
			if headerName == "" {
				headerName = "X-API-Key"
			}
			req.Header.Set(headerName, apiKey)
		}
		return secrets, nil

	case "bearer":
		token := firstNonEmpty(
			strings.TrimSpace(cred.Payload.Token),
			strings.TrimSpace(cred.Payload.AccessToken),
			strings.TrimSpace(cred.Payload.APIKey),
		)
		if token == "" {
			return secrets, fmt.Errorf("%w: missing bearer token material", ErrConnectionMissing)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return secrets, nil

	case "basic":
		if cred.Payload.Username == "" && cred.Payload.Password == "" {
			return secrets, fmt.Errorf("%w: missing basic auth username/password", ErrConnectionMissing)
		}
		req.SetBasicAuth(cred.Payload.Username, cred.Payload.Password)
		return secrets, nil

	case "oauth2":
		accessToken, err := a.resolveOAuth2AccessToken(ctx, conn, cred, secrets)
		if err != nil {
			return secrets, err
		}
		if accessToken != "" {
			secrets = append(secrets, accessToken)
			req.Header.Set("Authorization", "Bearer "+accessToken)
		}
		return secrets, nil

	default:
		return secrets, fmt.Errorf("%w: unsupported auth_type %q", ErrInvalidInput, authType)
	}
}

func (a *AuthInjector) resolveOAuth2AccessToken(
	ctx context.Context,
	conn ResolvedConnection,
	cred vault.DecryptedCredential,
	secrets []string,
) (string, error) {
	tokenURL := firstNonEmpty(
		strings.TrimSpace(cred.Payload.TokenURL),
		strings.TrimSpace(configString(conn.AuthConfig, "token_url")),
	)

	// Support static/pre-issued OAuth2 bearer tokens when no client-credentials token_url is configured.
	if tokenURL == "" && strings.TrimSpace(cred.Payload.AccessToken) != "" {
		return strings.TrimSpace(cred.Payload.AccessToken), nil
	}

	clientID := strings.TrimSpace(cred.Payload.ClientID)
	clientSecret := strings.TrimSpace(cred.Payload.ClientSecret)
	if tokenURL == "" || clientID == "" || clientSecret == "" {
		return "", fmt.Errorf("%w: oauth2 requires either access_token or (token_url, client_id, client_secret)", ErrConnectionMissing)
	}

	scopes := cred.Payload.Scopes
	if len(scopes) == 0 {
		scopes = configStringSlice(conn.AuthConfig, "scopes")
	}

	fingerprint := oauthFingerprint(tokenURL, clientID, clientSecret, scopes)
	key := cred.WorkspaceID + ":" + cred.ID
	now := a.nowFn()

	a.mu.Lock()
	if cached, ok := a.oauthTokens[key]; ok && cached.fingerprint == fingerprint && now.Add(oauthRefreshSafetyWindow).Before(cached.expiresAt) {
		tok := cached.accessToken
		a.mu.Unlock()
		return tok, nil
	}
	a.mu.Unlock()

	if err := a.validateURL(ctx, tokenURL); err != nil {
		return "", fmt.Errorf("%w: invalid oauth2 token_url: %s", ErrInvalidInput, redact.String(err.Error(), secrets...))
	}

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}

	tokenReq, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("build oauth2 token request: %s", redact.String(err.Error(), secrets...))
	}
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenReq.Header.Set("Accept", "application/json")

	resp, err := a.httpClient.Do(tokenReq)
	if err != nil {
		return "", fmt.Errorf("%w: oauth2 token exchange failed: %s", ErrUpstreamFailed, redact.String(err.Error(), secrets...))
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxOAuthResponseBytes))
	if err != nil {
		return "", fmt.Errorf("%w: read oauth2 token response: %s", ErrUpstreamFailed, redact.String(err.Error(), secrets...))
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		scrubbedBody := redact.String(string(redact.JSON(bodyBytes, secrets...)), secrets...)
		return "", fmt.Errorf("%w: oauth2 token endpoint returned HTTP %d: %s", ErrUpstreamFailed, resp.StatusCode, scrubbedBody)
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(bodyBytes, &tokenResp); err != nil || strings.TrimSpace(tokenResp.AccessToken) == "" {
		return "", fmt.Errorf("%w: invalid oauth2 token response payload", ErrUpstreamFailed)
	}

	ttl := defaultOAuthTokenTTL
	if tokenResp.ExpiresIn > 0 {
		ttl = time.Duration(tokenResp.ExpiresIn) * time.Second
	}

	a.mu.Lock()
	a.oauthTokens[key] = cachedOAuthToken{
		accessToken: tokenResp.AccessToken,
		fingerprint: fingerprint,
		expiresAt:   a.nowFn().Add(ttl),
	}
	a.mu.Unlock()

	return tokenResp.AccessToken, nil
}

func oauthFingerprint(tokenURL, clientID, clientSecret string, scopes []string) string {
	h := sha256.Sum256([]byte(tokenURL + "\x00" + clientID + "\x00" + clientSecret + "\x00" + strings.Join(scopes, " ")))
	return hex.EncodeToString(h[:])
}

func configString(cfg map[string]any, key string) string {
	if cfg == nil {
		return ""
	}
	if v, ok := cfg[key].(string); ok {
		return v
	}
	return ""
}

func configStringSlice(cfg map[string]any, key string) []string {
	if cfg == nil {
		return nil
	}
	switch raw := cfg[key].(type) {
	case []string:
		return raw
	case []any:
		out := make([]string, 0, len(raw))
		for _, item := range raw {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if strings.TrimSpace(raw) != "" {
			return strings.Fields(raw)
		}
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
