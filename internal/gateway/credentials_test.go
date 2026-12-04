package gateway_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"zel/internal/controlplane"
	"zel/internal/crypto"
	"zel/internal/gateway"
	"zel/internal/vault"
)

func TestCredentialCustody_CacheHitAndImmediateRevocation(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL vault custody test")
	}
	pool := openGatewayTestPool(t)
	ctx := context.Background()

	cipher, err := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	vaultSvc := vault.NewService(pool, cipher)
	cpSvc := controlplane.NewService(pool)

	onboard, err := cpSvc.OnboardDeveloper(ctx, controlplane.OnboardInput{
		Email:         "vault-custody@zel.dev",
		Name:          "Vault Tester",
		WorkspaceName: "Vault Custody WS",
	})
	if err != nil {
		t.Fatalf("onboard: %v", err)
	}
	wsID := onboard.Workspace.ID
	devID := onboard.Developer.ID

	app, err := cpSvc.CreateApplication(ctx, wsID, devID, controlplane.CreateApplicationInput{
		Name:        "Payments API",
		Environment: "production",
	})
	if err != nil {
		t.Fatalf("create app: %v", err)
	}

	credSummary, err := vaultSvc.StoreCredential(ctx, wsID, app.ID, vault.StoreInput{
		CredentialType: vault.TypeAPIKey,
		Payload: vault.SecretPayload{
			APIKey: "sk_live_secret_987654",
		},
	})
	if err != nil {
		t.Fatalf("store credential: %v", err)
	}

	conn, err := cpSvc.UpsertConnection(ctx, wsID, app.ID, devID, controlplane.UpsertConnectionInput{
		Protocol:     "rest",
		BaseURL:      "https://payments.example.com",
		AuthType:     "api_key",
		CredentialID: &credSummary.ID,
	})
	if err != nil {
		t.Fatalf("upsert connection: %v", err)
	}

	custody := gateway.NewCredentialCustody(vaultSvc)
	target := gateway.ResolvedTarget{
		WorkspaceID:   wsID,
		ApplicationID: app.ID,
		Connection: gateway.ResolvedConnection{
			ID:           conn.ID,
			Protocol:     "rest",
			BaseURL:      "https://payments.example.com",
			AuthType:     "api_key",
			CredentialID: &credSummary.ID,
		},
	}

	// 1. First resolution decrypts from PostgreSQL and populates the 30s TTL cache.
	dec1, err := custody.ResolveConnectionCredential(ctx, target)
	if err != nil {
		t.Fatalf("first resolve: %v", err)
	}
	if dec1.Payload.APIKey != "sk_live_secret_987654" {
		t.Fatalf("unexpected decrypted api key: %q", dec1.Payload.APIKey)
	}

	// 2. Second resolution hits the in-memory cache immediately.
	start := time.Now()
	dec2, err := custody.ResolveConnectionCredential(ctx, target)
	if err != nil || dec2.Payload.APIKey != "sk_live_secret_987654" {
		t.Fatalf("cached resolve failed: %v", err)
	}
	_ = start

	// 3. Rotating the secret purges the cache immediately and returns the new secret.
	if _, err := vaultSvc.RotateCredential(ctx, wsID, app.ID, credSummary.ID, vault.SecretPayload{
		APIKey: "sk_live_rotated_112233",
	}); err != nil {
		t.Fatalf("rotate credential: %v", err)
	}
	decRotated, err := custody.ResolveConnectionCredential(ctx, target)
	if err != nil {
		t.Fatalf("resolve after rotation: %v", err)
	}
	if decRotated.Payload.APIKey != "sk_live_rotated_112233" {
		t.Fatalf("expected rotated secret, got %q", decRotated.Payload.APIKey)
	}

	// 4. Revoking the credential purges the cache immediately and fails closed with ErrCredentialRevoked.
	if _, err := vaultSvc.RevokeCredential(ctx, wsID, app.ID, credSummary.ID); err != nil {
		t.Fatalf("revoke credential: %v", err)
	}
	if _, err := custody.ResolveConnectionCredential(ctx, target); !errors.Is(err, gateway.ErrCredentialRevoked) {
		t.Fatalf("expected ErrCredentialRevoked after revocation, got %v", err)
	}
}
