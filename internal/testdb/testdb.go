package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"zel/internal/database"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// NewPool connects a test to a fresh schema in a dedicated test database.
func NewPool(t testing.TB, ctx context.Context, databaseURL, scope string) (*pgxpool.Pool, error) {
	t.Helper()

	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse test database URL: %w", err)
	}
	if err := validateDatabaseName(cfg.ConnConfig.Database); err != nil {
		return nil, err
	}

	adminPool, err := database.ConnectPool(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("connect to test database: %w", err)
	}
	t.Cleanup(adminPool.Close)

	schemaName, err := newSchemaName(scope)
	if err != nil {
		return nil, err
	}
	quotedSchema := pgx.Identifier{schemaName}.Sanitize()
	if _, err := adminPool.Exec(ctx, "CREATE SCHEMA "+quotedSchema); err != nil {
		return nil, fmt.Errorf("create isolated test schema: %w", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := adminPool.Exec(cleanupCtx, "DROP SCHEMA "+quotedSchema+" CASCADE"); err != nil {
			t.Errorf("drop isolated test schema %q: %v", schemaName, err)
		}
	})

	testURL, err := url.Parse(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse test database URL: %w", err)
	}
	query := testURL.Query()
	query.Set("search_path", schemaName)
	testURL.RawQuery = query.Encode()

	pool, err := database.ConnectPool(ctx, testURL.String())
	if err != nil {
		return nil, fmt.Errorf("connect to isolated test schema: %w", err)
	}
	t.Cleanup(pool.Close)

	var currentSchema string
	if err := pool.QueryRow(ctx, "SELECT current_schema()").Scan(&currentSchema); err != nil {
		return nil, fmt.Errorf("verify isolated test schema: %w", err)
	}
	if currentSchema != schemaName {
		return nil, fmt.Errorf("test connection resolved schema %q, want isolated schema %q", currentSchema, schemaName)
	}
	return pool, nil
}

func validateDatabaseName(name string) error {
	if !strings.HasSuffix(strings.ToLower(name), "_test") {
		return fmt.Errorf("refusing database %q for tests: test database name must end in _test", name)
	}
	return nil
}

func newSchemaName(scope string) (string, error) {
	var randomBytes [8]byte
	if _, err := rand.Read(randomBytes[:]); err != nil {
		return "", fmt.Errorf("generate isolated test schema name: %w", err)
	}

	var safeScope strings.Builder
	for _, char := range strings.ToLower(scope) {
		switch {
		case char >= 'a' && char <= 'z', char >= '0' && char <= '9', char == '_':
			safeScope.WriteRune(char)
		case char == '-' || char == ' ':
			safeScope.WriteByte('_')
		}
	}
	if safeScope.Len() == 0 {
		safeScope.WriteString("suite")
	}

	return "zel_test_" + safeScope.String() + "_" + hex.EncodeToString(randomBytes[:]), nil
}
