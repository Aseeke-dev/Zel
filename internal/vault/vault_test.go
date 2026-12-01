package vault_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"

	"zel/internal/controlplane"
	"zel/internal/database"
	"zel/internal/vault"
)

const defaultVaultTestDBURL = "postgres://zel:zel_dev_password@localhost:5434/zel_test?sslmode=disable"
const testHexKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestVaultStoreRotateResolveAndRevoke(t *testing.T) {
	ctx := context.Background()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		dbURL = defaultVaultTestDBURL
	}

	adminPool, err := database.ConnectPool(ctx, dbURL)
	if err != nil {
		t.Fatalf("connect test postgres: %v", err)
	}
	t.Cleanup(adminPool.Close)

	schemaBytes := make([]byte, 8)
	if _, err := rand.Read(schemaBytes); err != nil {
		t.Fatalf("generate temporary schema name: %v", err)
	}
	schemaName := "vault_test_" + hex.EncodeToString(schemaBytes)
	if _, err := adminPool.Exec(ctx, fmt.Sprintf("CREATE SCHEMA %s", schemaName)); err != nil {
		t.Fatalf("create temporary schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := adminPool.Exec(context.Background(), fmt.Sprintf("DROP SCHEMA %s CASCADE", schemaName)); err != nil {
			t.Errorf("drop temporary schema: %v", err)
		}
	})

	testURL, err := url.Parse(dbURL)
	if err != nil {
		t.Fatalf("parse test postgres URL: %v", err)
	}
	query := testURL.Query()
	query.Set("search_path", schemaName)
	testURL.RawQuery = query.Encode()

	pool, err := database.ConnectPool(ctx, testURL.String())
	if err != nil {
		t.Fatalf("connect isolated test postgres: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := database.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	_, err = pool.Exec(ctx, `
		TRUNCATE TABLE
			audit_events, capabilities, connections, credentials,
			application_versions, application_members, applications,
			api_keys, workspace_members, workspaces, developers
		CASCADE
	`)
	if err != nil {
		t.Fatalf("truncate tables: %v", err)
	}

	cpStore := controlplane.NewPostgresStore(pool)
	cpSvc := controlplane.NewService(cpStore)

	tenantA, err := cpSvc.OnboardDeveloper(ctx, controlplane.OnboardInput{
		Email:         "vault-a@zel.dev",
		Name:          "Vault Dev A",
		WorkspaceSlug: "vault-ws-a",
	})
	if err != nil {
		t.Fatalf("onboard tenant A: %v", err)
	}
	tenantB, err := cpSvc.OnboardDeveloper(ctx, controlplane.OnboardInput{
		Email:         "vault-b@zel.dev",
		Name:          "Vault Dev B",
		WorkspaceSlug: "vault-ws-b",
	})
	if err != nil {
		t.Fatalf("onboard tenant B: %v", err)
	}

	appA, err := cpSvc.CreateApplication(ctx, tenantA.Workspace.ID, tenantA.Developer.ID, controlplane.CreateApplicationInput{
		Name: "Billing API",
	})
	if err != nil {
		t.Fatalf("create app A: %v", err)
	}

	cipher, err := vault.NewCipherFromEnv(testHexKey)
	if err != nil {
		t.Fatalf("NewCipherFromEnv: %v", err)
	}
	vSvc := vault.NewService(pool, cipher)

	rawSecret := "sk_live_super_secret_token_987654"
	summary, err := vSvc.Store(ctx, vault.StoreCredentialInput{
		WorkspaceID:    tenantA.Workspace.ID,
		ApplicationID:  appA.ID,
		CredentialType: vault.TypeAPIKey,
		Secret: vault.SecretPayload{
			APIKey:     rawSecret,
			HeaderName: "X-API-Key",
			In:         "header",
		},
	})
	if err != nil {
		t.Fatalf("vault.Store failed: %v", err)
	}
	if !strings.HasPrefix(summary.VaultRef, "vault://zel/") {
		t.Fatalf("expected vault://zel/ ref, got %s", summary.VaultRef)
	}
	if summary.KeyHint != "sk_l...7654" || strings.Contains(summary.KeyHint, "super_secret") {
		t.Fatalf("unexpected key_hint: %s", summary.KeyHint)
	}

	// Verify ciphertext stored in Postgres does not contain plaintext secret
	var storedCiphertext string
	if err := pool.QueryRow(ctx, `SELECT encrypted_payload FROM credentials WHERE id = $1`, summary.ID).Scan(&storedCiphertext); err != nil {
		t.Fatalf("query encrypted_payload: %v", err)
	}
	if strings.Contains(storedCiphertext, rawSecret) {
		t.Fatalf("raw secret leaked into database column")
	}

	// Cross-tenant vault resolution must fail
	if _, err := vSvc.ResolveForExecution(ctx, tenantB.Workspace.ID, summary.VaultRef); !errors.Is(err, vault.ErrCredentialNotFound) {
		t.Fatalf("expected ErrCredentialNotFound for cross-tenant lookup, got %v", err)
	}

	// Same-tenant execution resolution succeeds
	resolved, err := vSvc.ResolveForExecution(ctx, tenantA.Workspace.ID, summary.VaultRef)
	if err != nil || resolved.Secret.APIKey != rawSecret {
		t.Fatalf("expected resolved secret %q, got %+v (err=%v)", rawSecret, resolved, err)
	}

	// Rotate secret
	rotated, err := vSvc.Rotate(ctx, tenantA.Workspace.ID, appA.ID, summary.ID, vault.SecretPayload{
		APIKey:     "sk_live_rotated_key_1122",
		HeaderName: "X-API-Key",
		In:         "header",
	})
	if err != nil || rotated.KeyHint != "sk_l...1122" {
		t.Fatalf("rotate failed: %+v (err=%v)", rotated, err)
	}

	// Revoke credential and confirm execution resolution is denied
	if err := vSvc.Revoke(ctx, tenantA.Workspace.ID, appA.ID, summary.ID); err != nil {
		t.Fatalf("revoke failed: %v", err)
	}
	if _, err := vSvc.ResolveForExecution(ctx, tenantA.Workspace.ID, summary.VaultRef); !errors.Is(err, vault.ErrCredentialRevoked) {
		t.Fatalf("expected ErrCredentialRevoked after revoke, got %v", err)
	}
}
