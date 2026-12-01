package mcp

import (
	"fmt"
	"net/http"
	"strings"

	"zel/internal/vault"
)

// applyCredential injects decrypted vault credentials into an outbound HTTP request in memory.
func applyCredential(req *http.Request, cred *vault.DecryptedCredential) error {
	if cred == nil {
		return nil
	}

	switch cred.CredentialType {
	case vault.TypeAPIKey:
		apiKey := strings.TrimSpace(cred.Secret.APIKey)
		if apiKey == "" {
			return fmt.Errorf("%w: vault api_key secret is empty", ErrMCPHandshakeFailed)
		}
		if strings.EqualFold(strings.TrimSpace(cred.Secret.In), "query") {
			param := strings.TrimSpace(cred.Secret.QueryParam)
			if param == "" {
				param = "api_key"
			}
			q := req.URL.Query()
			q.Set(param, apiKey)
			req.URL.RawQuery = q.Encode()
			return nil
		}
		header := strings.TrimSpace(cred.Secret.HeaderName)
		if header == "" {
			header = "X-API-Key"
		}
		req.Header.Set(header, apiKey)
		return nil

	case vault.TypeBearer:
		tok := strings.TrimSpace(cred.Secret.Token)
		if tok == "" {
			return fmt.Errorf("%w: vault bearer token is empty", ErrMCPHandshakeFailed)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		return nil

	case vault.TypeBasic:
		user := strings.TrimSpace(cred.Secret.Username)
		pass := strings.TrimSpace(cred.Secret.Password)
		if user == "" || pass == "" {
			return fmt.Errorf("%w: vault basic auth username or password is empty", ErrMCPHandshakeFailed)
		}
		req.SetBasicAuth(user, pass)
		return nil

	case vault.TypeOAuth2:
		accessTok := strings.TrimSpace(cred.Secret.AccessToken)
		if accessTok == "" {
			return fmt.Errorf("%w: oauth2 credential requires an active access_token for upstream MCP calls", ErrMCPHandshakeFailed)
		}
		req.Header.Set("Authorization", "Bearer "+accessTok)
		return nil

	default:
		return fmt.Errorf("%w: unsupported credential type %q", ErrMCPHandshakeFailed, cred.CredentialType)
	}
}

// SanitizeError removes any raw secret strings from error messages before logging or returning to clients.
func SanitizeError(err error, cred *vault.DecryptedCredential) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if cred == nil {
		return msg
	}

	secrets := []string{
		cred.Secret.APIKey,
		cred.Secret.Token,
		cred.Secret.Password,
		cred.Secret.ClientSecret,
		cred.Secret.AccessToken,
		cred.Secret.RefreshToken,
	}
	for _, s := range secrets {
		trimmed := strings.TrimSpace(s)
		if len(trimmed) >= 4 {
			msg = strings.ReplaceAll(msg, trimmed, "[REDACTED]")
		}
	}
	return msg
}
