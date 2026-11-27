package database_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"zel/internal/database"
)

const defaultTestDatabaseURL = "postgres://zel:zel_dev_password@localhost:5434/zel_test?sslmode=disable"

func TestConnectPoolAndRunMigrations(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		databaseURL = defaultTestDatabaseURL
	}

	adminPool, err := database.ConnectPool(ctx, databaseURL)
	if err != nil {
		t.Fatalf("connect to test postgres: %v", err)
	}
	t.Cleanup(adminPool.Close)

	schemaBytes := make([]byte, 8)
	if _, err := rand.Read(schemaBytes); err != nil {
		t.Fatalf("generate temporary schema name: %v", err)
	}
	schemaName := "db_test_" + hex.EncodeToString(schemaBytes)
	if _, err := adminPool.Exec(ctx, fmt.Sprintf("CREATE SCHEMA %s", schemaName)); err != nil {
		t.Fatalf("create temporary schema: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := adminPool.Exec(cleanupCtx, fmt.Sprintf("DROP SCHEMA %s CASCADE", schemaName)); err != nil {
			t.Errorf("drop temporary schema: %v", err)
		}
	})

	testURL, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatalf("parse test postgres URL: %v", err)
	}
	query := testURL.Query()
	query.Set("search_path", schemaName)
	testURL.RawQuery = query.Encode()

	pool, err := database.ConnectPool(ctx, testURL.String())
	if err != nil {
		t.Fatalf("connect isolated test pool: %v", err)
	}
	t.Cleanup(pool.Close)

	if got := pool.Config().MaxConns; got != 20 {
		t.Errorf("MaxConns = %d, want 20", got)
	}
	if got := pool.Config().MinConns; got != 2 {
		t.Errorf("MinConns = %d, want 2", got)
	}

	if err := database.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("run migrations the first time: %v", err)
	}

	var migrationCountAfterFirstRun int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&migrationCountAfterFirstRun); err != nil {
		t.Fatalf("count migrations after first run: %v", err)
	}
	if migrationCountAfterFirstRun == 0 {
		t.Fatal("no migrations were recorded after the first run")
	}
	if err := database.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("run migrations a second time: %v", err)
	}
	var migrationCountAfterSecondRun int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&migrationCountAfterSecondRun); err != nil {
		t.Fatalf("count migrations after second run: %v", err)
	}
	if migrationCountAfterSecondRun != migrationCountAfterFirstRun {
		t.Fatalf("migration count after second run = %d, want unchanged at %d", migrationCountAfterSecondRun, migrationCountAfterFirstRun)
	}

	var developersTable string
	if err := pool.QueryRow(ctx, `SELECT to_regclass('developers')::text`).Scan(&developersTable); err != nil {
		t.Fatalf("check migrated developers table: %v", err)
	}
	if developersTable != "developers" {
		t.Fatalf("developers table = %q, want it to exist in the isolated schema", developersTable)
	}
}
