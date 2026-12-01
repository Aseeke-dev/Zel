package vault

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalidCredential  = errors.New("invalid credential")
	ErrCredentialNotFound = errors.New("credential not found")
	ErrCredentialRevoked  = errors.New("credential has been revoked")
)

// CredentialType enumerates supported upstream authentication credential formats.
type CredentialType string

const (
	TypeAPIKey CredentialType = "api_key"
	TypeBearer CredentialType = "bearer"
	TypeBasic  CredentialType = "basic"
	TypeOAuth2 CredentialType = "oauth2"
)

func (t CredentialType) IsValid() bool {
	switch t {
	case TypeAPIKey, TypeBearer, TypeBasic, TypeOAuth2:
		return true
	default:
		return false
	}
}

// SecretPayload holds the structured secret material encrypted at rest inside the vault.
type SecretPayload struct {
	// TypeAPIKey fields
	APIKey     string `json:"api_key,omitempty"`
	HeaderName string `json:"header_name,omitempty"`
	QueryParam string `json:"query_param,omitempty"`
	In         string `json:"in,omitempty"` // "header" (default) or "query"

	// TypeBearer fields
	Token string `json:"token,omitempty"`

	// TypeBasic fields
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`

	// TypeOAuth2 fields
	ClientID     string   `json:"client_id,omitempty"`
	ClientSecret string   `json:"client_secret,omitempty"`
	AccessToken  string   `json:"access_token,omitempty"`
	RefreshToken string   `json:"refresh_token,omitempty"`
	TokenURL     string   `json:"token_url,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
}

// CredentialSummary is the safe, non-secret metadata view returned by Control Plane APIs.
type CredentialSummary struct {
	ID             string         `json:"id"`
	WorkspaceID    string         `json:"workspace_id"`
	ApplicationID  string         `json:"application_id"`
	VaultRef       string         `json:"vault_ref"`
	CredentialType CredentialType `json:"credential_type"`
	KeyHint        string         `json:"key_hint"`
	Revoked        bool           `json:"revoked"`
	RotatedAt      *time.Time     `json:"rotated_at,omitempty"`
	RevokedAt      *time.Time     `json:"revoked_at,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// DecryptedCredential is returned exclusively to internal execution adapters at call time.
type DecryptedCredential struct {
	ID             string
	WorkspaceID    string
	ApplicationID  string
	VaultRef       string
	CredentialType CredentialType
	Secret         SecretPayload
}

// StoreCredentialInput defines inputs for registering a new upstream secret in the vault.
type StoreCredentialInput struct {
	WorkspaceID    string
	ApplicationID  string
	CredentialType CredentialType
	Secret         SecretPayload
}

// Service manages tenant-isolated encrypted credentials and vault:// references.
type Service struct {
	pool   *pgxpool.Pool
	cipher *Cipher
}

// NewService constructs a Credential Vault service backed by PostgreSQL and an AES-256-GCM Cipher.
func NewService(pool *pgxpool.Pool, cipher *Cipher) *Service {
	return &Service{
		pool:   pool,
		cipher: cipher,
	}
}

func newCredentialID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate credential id: %w", err)
	}
	return "cred_" + hex.EncodeToString(b[:]), nil
}

// ValidateAndMask validates a SecretPayload against its CredentialType and computes a safe key_hint.
func ValidateAndMask(credType CredentialType, secret SecretPayload) (string, error) {
	if !credType.IsValid() {
		return "", fmt.Errorf("%w: unsupported credential_type %q", ErrInvalidCredential, credType)
	}

	switch credType {
	case TypeAPIKey:
		val := strings.TrimSpace(secret.APIKey)
		if val == "" {
			return "", fmt.Errorf("%w: api_key is required", ErrInvalidCredential)
		}
		location := strings.ToLower(strings.TrimSpace(secret.In))
		if location == "" {
			location = "header"
		}
		if location != "header" && location != "query" {
			return "", fmt.Errorf("%w: api_key 'in' must be 'header' or 'query'", ErrInvalidCredential)
		}
		return maskToken(val), nil

	case TypeBearer:
		val := strings.TrimSpace(secret.Token)
		if val == "" {
			return "", fmt.Errorf("%w: bearer token is required", ErrInvalidCredential)
		}
		return maskToken(val), nil

	case TypeBasic:
		user := strings.TrimSpace(secret.Username)
		pass := strings.TrimSpace(secret.Password)
		if user == "" || pass == "" {
			return "", fmt.Errorf("%w: username and password are required for basic auth", ErrInvalidCredential)
		}
		return user + ":****", nil

	case TypeOAuth2:
		clientID := strings.TrimSpace(secret.ClientID)
		clientSecret := strings.TrimSpace(secret.ClientSecret)
		accessTok := strings.TrimSpace(secret.AccessToken)
		if accessTok == "" && (clientID == "" || clientSecret == "") {
			return "", fmt.Errorf("%w: oauth2 requires either client_id + client_secret or access_token", ErrInvalidCredential)
		}
		if clientSecret != "" {
			return fmt.Sprintf("client:%s (%s)", maskToken(clientID), maskToken(clientSecret)), nil
		}
		return maskToken(accessTok), nil
	}

	return "", ErrInvalidCredential
}

func maskToken(raw string) string {
	trimmed := strings.TrimSpace(raw)
	n := len(trimmed)
	if n <= 4 {
		return "****"
	}
	if n <= 8 {
		return "****" + trimmed[n-2:]
	}
	return trimmed[:4] + "..." + trimmed[n-4:]
}

// Store encrypts the secret payload, saves it in PostgreSQL, and returns a masked summary + vault:// ref.
func (s *Service) Store(ctx context.Context, in StoreCredentialInput) (CredentialSummary, error) {
	if strings.TrimSpace(in.WorkspaceID) == "" || strings.TrimSpace(in.ApplicationID) == "" {
		return CredentialSummary{}, fmt.Errorf("%w: workspace_id and application_id are required", ErrInvalidCredential)
	}

	hint, err := ValidateAndMask(in.CredentialType, in.Secret)
	if err != nil {
		return CredentialSummary{}, err
	}

	credID, err := newCredentialID()
	if err != nil {
		return CredentialSummary{}, err
	}
	vaultRef := fmt.Sprintf("vault://zel/%s/%s/%s", in.WorkspaceID, in.ApplicationID, credID)

	plainBytes, err := json.Marshal(in.Secret)
	if err != nil {
		return CredentialSummary{}, fmt.Errorf("marshal secret payload: %w", err)
	}
	encrypted, err := s.cipher.Encrypt(plainBytes)
	if err != nil {
		return CredentialSummary{}, err
	}

	now := time.Now().UTC()
	_, err = s.pool.Exec(ctx, `
		INSERT INTO credentials (
			id, workspace_id, application_id, vault_ref, credential_type,
			encrypted_payload, key_hint, created_at, updated_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, credID, in.WorkspaceID, in.ApplicationID, vaultRef, string(in.CredentialType), encrypted, hint, now, now)
	if err != nil {
		return CredentialSummary{}, mapVaultDBError(err)
	}

	return CredentialSummary{
		ID:             credID,
		WorkspaceID:    in.WorkspaceID,
		ApplicationID:  in.ApplicationID,
		VaultRef:       vaultRef,
		CredentialType: in.CredentialType,
		KeyHint:        hint,
		Revoked:        false,
		CreatedAt:      now,
		UpdatedAt:      now,
	}, nil
}

// ListByApplication returns masked credential summaries for an application (never raw secrets).
func (s *Service) ListByApplication(ctx context.Context, workspaceID, applicationID string) ([]CredentialSummary, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, workspace_id, application_id, vault_ref, credential_type,
		       key_hint, rotated_at, revoked_at, created_at, updated_at
		FROM credentials
		WHERE workspace_id = $1 AND application_id = $2
		ORDER BY created_at DESC
	`, workspaceID, applicationID)
	if err != nil {
		return nil, mapVaultDBError(err)
	}
	defer rows.Close()

	out := make([]CredentialSummary, 0)
	for rows.Next() {
		var c CredentialSummary
		var credType string
		if err := rows.Scan(
			&c.ID, &c.WorkspaceID, &c.ApplicationID, &c.VaultRef, &credType,
			&c.KeyHint, &c.RotatedAt, &c.RevokedAt, &c.CreatedAt, &c.UpdatedAt,
		); err != nil {
			return nil, mapVaultDBError(err)
		}
		c.CredentialType = CredentialType(credType)
		c.Revoked = c.RevokedAt != nil
		out = append(out, c)
	}
	return out, mapVaultDBError(rows.Err())
}

// GetMetadata returns masked metadata for a single credential within a workspace/application.
func (s *Service) GetMetadata(ctx context.Context, workspaceID, applicationID, credentialID string) (CredentialSummary, error) {
	var c CredentialSummary
	var credType string
	err := s.pool.QueryRow(ctx, `
		SELECT id, workspace_id, application_id, vault_ref, credential_type,
		       key_hint, rotated_at, revoked_at, created_at, updated_at
		FROM credentials
		WHERE workspace_id = $1 AND application_id = $2 AND id = $3
	`, workspaceID, applicationID, credentialID).Scan(
		&c.ID, &c.WorkspaceID, &c.ApplicationID, &c.VaultRef, &credType,
		&c.KeyHint, &c.RotatedAt, &c.RevokedAt, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		return CredentialSummary{}, mapVaultDBError(err)
	}
	c.CredentialType = CredentialType(credType)
	c.Revoked = c.RevokedAt != nil
	return c, nil
}

// Rotate replaces the encrypted secret material for an active credential and updates key_hint.
func (s *Service) Rotate(ctx context.Context, workspaceID, applicationID, credentialID string, newSecret SecretPayload) (CredentialSummary, error) {
	existing, err := s.GetMetadata(ctx, workspaceID, applicationID, credentialID)
	if err != nil {
		return CredentialSummary{}, err
	}
	if existing.Revoked {
		return CredentialSummary{}, ErrCredentialRevoked
	}

	newHint, err := ValidateAndMask(existing.CredentialType, newSecret)
	if err != nil {
		return CredentialSummary{}, err
	}

	plainBytes, err := json.Marshal(newSecret)
	if err != nil {
		return CredentialSummary{}, fmt.Errorf("marshal rotated secret: %w", err)
	}
	encrypted, err := s.cipher.Encrypt(plainBytes)
	if err != nil {
		return CredentialSummary{}, err
	}

	now := time.Now().UTC()
	_, err = s.pool.Exec(ctx, `
		UPDATE credentials
		SET encrypted_payload = $1, key_hint = $2, rotated_at = $3, updated_at = $3
		WHERE workspace_id = $4 AND application_id = $5 AND id = $6 AND revoked_at IS NULL
	`, encrypted, newHint, now, workspaceID, applicationID, credentialID)
	if err != nil {
		return CredentialSummary{}, mapVaultDBError(err)
	}

	existing.KeyHint = newHint
	existing.RotatedAt = &now
	existing.UpdatedAt = now
	return existing, nil
}

// Revoke marks a credential revoked so subsequent execution-time lookups are denied immediately.
func (s *Service) Revoke(ctx context.Context, workspaceID, applicationID, credentialID string) error {
	now := time.Now().UTC()
	tag, err := s.pool.Exec(ctx, `
		UPDATE credentials
		SET revoked_at = COALESCE(revoked_at, $1), updated_at = $1
		WHERE workspace_id = $2 AND application_id = $3 AND id = $4
	`, now, workspaceID, applicationID, credentialID)
	if err != nil {
		return mapVaultDBError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrCredentialNotFound
	}
	return nil
}

// ResolveForExecution decrypts an active credential by vault_ref strictly within workspaceID.
func (s *Service) ResolveForExecution(ctx context.Context, workspaceID, vaultRef string) (DecryptedCredential, error) {
	var out DecryptedCredential
	var credType, encrypted string
	var revokedAt *time.Time

	err := s.pool.QueryRow(ctx, `
		SELECT id, workspace_id, application_id, vault_ref, credential_type, encrypted_payload, revoked_at
		FROM credentials
		WHERE workspace_id = $1 AND vault_ref = $2
	`, workspaceID, strings.TrimSpace(vaultRef)).Scan(
		&out.ID, &out.WorkspaceID, &out.ApplicationID, &out.VaultRef, &credType, &encrypted, &revokedAt,
	)
	if err != nil {
		return DecryptedCredential{}, mapVaultDBError(err)
	}
	if revokedAt != nil {
		return DecryptedCredential{}, ErrCredentialRevoked
	}

	plainBytes, err := s.cipher.Decrypt(encrypted)
	if err != nil {
		return DecryptedCredential{}, err
	}
	if err := json.Unmarshal(plainBytes, &out.Secret); err != nil {
		return DecryptedCredential{}, fmt.Errorf("unmarshal decrypted secret: %w", err)
	}
	out.CredentialType = CredentialType(credType)
	return out, nil
}

func mapVaultDBError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrCredentialNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return ErrCredentialNotFound
		case "23514":
			return ErrInvalidCredential
		}
	}
	return err
}
