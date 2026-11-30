package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zel/internal/controlplane"
	"zel/internal/database"
	"zel/internal/middleware"
)

const defaultCLITestDBURL = "postgres://zel:zel_dev_password@localhost:5434/zel_test?sslmode=disable"

func TestCLIEndToEndWorkflow(t *testing.T) {
	ctx := context.Background()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		dbURL = defaultCLITestDBURL
	}

	pool, err := database.ConnectPool(ctx, dbURL)
	if err != nil {
		t.Fatalf("connect test postgres: %v", err)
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

	store := controlplane.NewPostgresStore(pool)
	svc := controlplane.NewService(store)
	rl := middleware.NewTenantRateLimiter()
	auth := middleware.TenantAuth(svc)
	protect := func(next http.Handler) http.Handler {
		return auth(rl.Middleware(next))
	}

	mux := http.NewServeMux()
	controlplane.NewHandler(svc, rl).RegisterRoutes(mux, protect)
	ts := httptest.NewServer(middleware.RequestID(mux))
	t.Cleanup(ts.Close)

	// Isolate CLI config file in temp dir
	cfgPath := filepath.Join(t.TempDir(), ".zel", "config.json")
	t.Setenv("ZEL_CONFIG_PATH", cfgPath)

	execCLI := func(args ...string) string {
		t.Helper()
		var outBuf, errBuf bytes.Buffer
		if err := run(args, &outBuf, &errBuf); err != nil {
			t.Fatalf("zel %v failed: %v (stderr=%s)", args, err, errBuf.String())
		}
		return outBuf.String()
	}

	// 1. zel init
	initOut := execCLI("init",
		"--api-url", ts.URL,
		"--email", "cli-dev@zel.dev",
		"--name", "CLI Developer",
		"--workspace", "cli-workspace",
	)
	if !strings.Contains(initOut, "Workspace initialized:") {
		t.Fatalf("unexpected init output: %s", initOut)
	}

	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("expected config file at %s: %v", cfgPath, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on config file, got %o", info.Mode().Perm())
	}

	// 2. zel auth whoami
	whoOut := execCLI("auth", "whoami")
	if !strings.Contains(whoOut, "cli-dev@zel.dev") || !strings.Contains(whoOut, "cli-workspace") {
		t.Fatalf("unexpected whoami output: %s", whoOut)
	}

	// 3. zel app create --json
	createJSON := execCLI("app", "create",
		"--name", "Orders Service",
		"--description", "Existing REST API for customer orders",
		"--env", "production",
		"--json",
	)
	var created appRecord
	if err := json.Unmarshal([]byte(createJSON), &created); err != nil {
		t.Fatalf("unmarshal created app: %v", err)
	}
	if created.ID == "" || created.Status != "draft" {
		t.Fatalf("unexpected created app: %+v", created)
	}

	// 4. zel app list
	listOut := execCLI("app", "list")
	if !strings.Contains(listOut, created.ID) || !strings.Contains(listOut, "Orders Service") {
		t.Fatalf("unexpected app list output: %s", listOut)
	}

	// 5. zel app get <id>
	getOut := execCLI("app", "get", created.ID)
	if !strings.Contains(getOut, "Orders Service") || !strings.Contains(getOut, "draft") {
		t.Fatalf("unexpected app get output: %s", getOut)
	}
}
