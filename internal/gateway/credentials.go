package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"zel/internal/vault"
)

// CredentialResolver abstracts execution-time Vault decryption for the Gateway.
type CredentialResolver interface {
	ResolveForGatewayExecution(
		ctx context.Context,
		workspaceID, applicationID, connectionID, credentialID string,
	) (vault.DecryptedCredential, error)
}

// CredentialCustody mediates in-memory credential resolution for live and test invocations.
type CredentialCustody struct {
	resolver CredentialResolver
}

func NewCredentialCustody(resolver CredentialResolver) *CredentialCustody {
	return &CredentialCustody{resolver: resolver}
}

// ResolveConnectionCredential resolves and decrypts the credential required by target.Connection
// strictly in memory. For auth_type == "none", it returns an empty credential without error.
func (c *CredentialCustody) ResolveConnectionCredential(ctx context.Context, target ResolvedTarget) (vault.DecryptedCredential, error) {
	authType := strings.ToLower(strings.TrimSpace(target.Connection.AuthType))
	if authType == "" || authType == "none" {
		return vault.DecryptedCredential{}, nil
	}

	if target.Connection.CredentialID == nil || strings.TrimSpace(*target.Connection.CredentialID) == "" {
		return vault.DecryptedCredential{}, fmt.Errorf("%w: auth_type %q requires a configured credential_id", ErrConnectionMissing, authType)
	}
	if c == nil || c.resolver == nil {
		return vault.DecryptedCredential{}, fmt.Errorf("%w: credential resolver is not configured", ErrConnectionMissing)
	}

	cred, err := c.resolver.ResolveForGatewayExecution(
		ctx,
		target.WorkspaceID,
		target.ApplicationID,
		target.Connection.ID,
		*target.Connection.CredentialID,
	)
	if err != nil {
		if errors.Is(err, vault.ErrCredentialRevoked) {
			return vault.DecryptedCredential{}, ErrCredentialRevoked
		}
		if errors.Is(err, vault.ErrNotFound) {
			return vault.DecryptedCredential{}, ErrConnectionMissing
		}
		return vault.DecryptedCredential{}, err
	}
	return cred, nil
}

// ExtractSecretValues collects all non-empty secret strings from a DecryptedCredential
// so downstream redactors and error handlers never leak raw credentials.
func ExtractSecretValues(cred vault.DecryptedCredential) []string {
	candidates := []string{
		cred.Payload.APIKey,
		cred.Payload.Token,
		cred.Payload.Password,
		cred.Payload.ClientSecret,
		cred.Payload.AccessToken,
		cred.Payload.RefreshToken,
	}
	out := make([]string, 0, len(candidates))
	for _, v := range candidates {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}
