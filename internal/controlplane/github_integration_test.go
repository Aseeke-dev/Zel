package controlplane_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"testing"

	"zel/internal/controlplane"
	"zel/internal/crypto"
	"zel/internal/database"
	"zel/internal/github"
	"zel/internal/middleware"
	"zel/internal/worker"

	"github.com/jackc/pgx/v5/pgxpool"
)

type recordedWebhook struct {
	ID          int64
	Owner       string
	Repo        string
	CallbackURL string
	Secret      string
}

type mockGitHubClient struct {
	mu           sync.Mutex
	nextHookID   int64
	createdHooks map[int64]recordedWebhook
	deletedHooks []int64
}

func newMockGitHubClient() *mockGitHubClient {
	return &mockGitHubClient{
		nextHookID:   100,
		createdHooks: make(map[int64]recordedWebhook),
	}
}

func (m *mockGitHubClient) ExchangeCode(_ context.Context, _, _, code, _ string) (github.OAuthTokenResponse, error) {
	if code == "bad-code" {
		return github.OAuthTokenResponse{}, github.ErrGitHubAPI
	}
	return github.OAuthTokenResponse{
		AccessToken: "gho_mock_access_token_" + code,
		TokenType:   "bearer",
		Scope:       "repo,admin:repo_hook,read:user",
	}, nil
}

func (m *mockGitHubClient) GetAuthenticatedUser(_ context.Context, _ string) (github.GitHubUser, error) {
	return github.GitHubUser{
		ID:        424242,
		Login:     "aseeke-dev",
		AvatarURL: "https://avatars.githubusercontent.com/u/424242",
	}, nil
}

func (m *mockGitHubClient) ListRepositories(_ context.Context, _ string) ([]github.GitHubRepoInfo, error) {
	return []github.GitHubRepoInfo{
		{
			ID:            9001,
			Name:          "nexamarket",
			FullName:      "aseeke-dev/nexamarket",
			Private:       true,
			DefaultBranch: "main",
			HTMLURL:       "https://github.com/aseeke-dev/nexamarket",
		},
		{
			ID:            9002,
			Name:          "mailserver",
			FullName:      "aseeke-dev/mailserver",
			Private:       false,
			DefaultBranch: "main",
			HTMLURL:       "https://github.com/aseeke-dev/mailserver",
		},
	}, nil
}

func (m *mockGitHubClient) GetRepository(_ context.Context, _, owner, repo string) (github.GitHubRepoInfo, error) {
	full := owner + "/" + repo
	switch full {
	case "aseeke-dev/nexamarket":
		return github.GitHubRepoInfo{
			ID:            9001,
			Name:          "nexamarket",
			FullName:      "aseeke-dev/nexamarket",
			Private:       true,
			DefaultBranch: "main",
			HTMLURL:       "https://github.com/aseeke-dev/nexamarket",
		}, nil
	case "aseeke-dev/mailserver":
		return github.GitHubRepoInfo{
			ID:            9002,
			Name:          "mailserver",
			FullName:      "aseeke-dev/mailserver",
			Private:       false,
			DefaultBranch: "main",
			HTMLURL:       "https://github.com/aseeke-dev/mailserver",
		}, nil
	default:
		return github.GitHubRepoInfo{}, github.ErrNotFound
	}
}

func (m *mockGitHubClient) ListBranches(_ context.Context, _, _, _ string) ([]github.GitHubBranchInfo, error) {
	return []github.GitHubBranchInfo{
		{Name: "main", CommitSHA: "1111111111111111111111111111111111111111", Protected: true},
		{Name: "dev", CommitSHA: "2222222222222222222222222222222222222222", Protected: false},
	}, nil
}

func (m *mockGitHubClient) CreateWebhook(_ context.Context, _, owner, repo, callbackURL, secret string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextHookID++
	id := m.nextHookID
	m.createdHooks[id] = recordedWebhook{
		ID:          id,
		Owner:       owner,
		Repo:        repo,
		CallbackURL: callbackURL,
		Secret:      secret,
	}
	return id, nil
}

func (m *mockGitHubClient) DeleteWebhook(_ context.Context, _, _, _ string, webhookID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.createdHooks, webhookID)
	m.deletedHooks = append(m.deletedHooks, webhookID)
	return nil
}

func (m *mockGitHubClient) latestWebhookSecret(t *testing.T, hookID int64) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	hook, ok := m.createdHooks[hookID]
	if !ok {
		t.Fatalf("expected mock webhook %d to exist", hookID)
	}
	return hook.Secret
}

func setupGitHubTestServer(t *testing.T) (*httptest.Server, *pgxpool.Pool, *worker.DeploymentWorker, *mockGitHubClient) {
	t.Helper()

	ctx := context.Background()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		dbURL = defaultTestDatabaseURL
	}

	pool, err := database.ConnectPool(ctx, dbURL)
	if err != nil {
		t.Fatalf("connect test postgres (%s): %v", dbURL, err)
	}
	t.Cleanup(pool.Close)

	if err := database.RunMigrations(ctx, pool); err != nil {
		t.Fatalf("run test migrations: %v", err)
	}

	_, err = pool.Exec(ctx, `
		TRUNCATE TABLE
			webhook_deliveries,
			application_repositories,
			github_connections,
			deployment_logs,
			deployment_jobs,
			deployments,
			application_components,
			application_versions,
			application_members,
			applications,
			api_keys,
			workspace_members,
			workspaces,
			developers
		CASCADE
	`)
	if err != nil {
		t.Fatalf("truncate test tables: %v", err)
	}

	cipher, err := crypto.NewCipherFromEnv("")
	if err != nil {
		t.Fatalf("init cipher: %v", err)
	}

	store := controlplane.NewPostgresStore(pool)
	svc := controlplane.NewService(store)
	rateLimiter := middleware.NewTenantRateLimiter()

	mockGH := newMockGitHubClient()
	ghStore := github.NewStore(pool)
	ghSvc := github.NewService(ghStore, mockGH, cipher, github.Config{
		ClientID:      "zel_gh_client_id_test",
		ClientSecret:  "zel_gh_client_secret_test",
		PublicBaseURL: "https://api.zel.test",
	})
	ghSvc.SetDeploymentTrigger(svc)

	authMiddleware := middleware.TenantAuth(svc)
	protect := func(next http.Handler) http.Handler {
		return authMiddleware(rateLimiter.Middleware(next))
	}

	mux := http.NewServeMux()
	handler := controlplane.NewHandler(svc, rateLimiter)
	handler.SetGitHubService(ghSvc)
	handler.RegisterRoutes(mux, protect)

	ts := httptest.NewServer(middleware.RequestID(mux))
	t.Cleanup(ts.Close)

	provisioner := worker.NewSimulatedProvisioner(0)
	deploymentWorker := worker.NewDeploymentWorker(store, provisioner, worker.Config{
		WorkerID: "test-gh-worker",
	}, nil)

	return ts, pool, deploymentWorker, mockGH
}

func connectGitHubForTenant(t *testing.T, ts *httptest.Server, apiKey string) {
	t.Helper()

	authResp, authData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/github/authorize", apiKey, nil, nil)
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /v1/github/authorize, got %d: %v", authResp.StatusCode, authData)
	}
	state := authData["state"].(string)
	if state == "" {
		t.Fatalf("expected non-empty signed oauth state")
	}

	cbURL := ts.URL + "/v1/github/callback?code=valid_code_123&state=" + url.QueryEscape(state)
	cbResp, cbData := doJSON(t, ts.Client(), http.MethodGet, cbURL, "", nil, nil)
	if cbResp.StatusCode != http.StatusOK || cbData["connected"] != true {
		t.Fatalf("expected 200 OK from /v1/github/callback, got %d: %v", cbResp.StatusCode, cbData)
	}
	conn := cbData["connection"].(map[string]any)
	if conn["github_login"] != "aseeke-dev" {
		t.Fatalf("expected github_login 'aseeke-dev', got %v", conn["github_login"])
	}
	if _, leaked := conn["access_token_encrypted"]; leaked {
		t.Fatalf("encrypted access token must never be serialized in JSON response")
	}
}

func TestGitHubOAuthRepoDiscoveryAndBinding(t *testing.T) {
	ts, _, _, mockGH := setupGitHubTestServer(t)

	ownerKey, _, _ := onboardTenant(t, ts, "ibrahim@zel.dev", "Ibrahim", "ibrahim-ws")
	otherKey, _, _ := onboardTenant(t, ts, "other@zel.dev", "Other", "other-ws")

	// Before connecting GitHub, status reports connected=false.
	statusBeforeResp, statusBefore := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/github/connection", ownerKey, nil, nil)
	if statusBeforeResp.StatusCode != http.StatusOK || statusBefore["connected"] != false {
		t.Fatalf("expected connected=false initially, got %v", statusBefore)
	}

	// Complete OAuth flow and verify connection status.
	connectGitHubForTenant(t, ts, ownerKey)

	statusAfterResp, statusAfter := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/github/connection", ownerKey, nil, nil)
	if statusAfterResp.StatusCode != http.StatusOK || statusAfter["connected"] != true {
		t.Fatalf("expected connected=true after callback, got %v", statusAfter)
	}

	// List repositories and branches.
	reposResp, reposData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/github/repositories", ownerKey, nil, nil)
	if reposResp.StatusCode != http.StatusOK || reposData["count"].(float64) != 2 {
		t.Fatalf("expected 2 repositories, got status=%d data=%v", reposResp.StatusCode, reposData)
	}

	branchesResp, branchesData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/github/repositories/aseeke-dev/nexamarket/branches", ownerKey, nil, nil)
	if branchesResp.StatusCode != http.StatusOK || branchesData["count"].(float64) != 2 {
		t.Fatalf("expected 2 branches, got status=%d data=%v", branchesResp.StatusCode, branchesData)
	}

	// Create application and bind repository.
	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", ownerKey, nil, map[string]string{
		"name":        "NexaMarket",
		"environment": "production",
	})
	appID := app["id"].(string)

	bindResp, bindData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/repository", ownerKey, nil, map[string]any{
		"repo_full_name": "aseeke-dev/nexamarket",
		"deploy_branch":  "main",
		"root_directory": "./backend",
	})
	if bindResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created binding repository, got %d: %v", bindResp.StatusCode, bindData)
	}
	if bindData["root_directory"] != "backend" || bindData["auto_deploy_enabled"] != true {
		t.Fatalf("unexpected repository binding fields: %v", bindData)
	}
	if _, leaked := bindData["webhook_secret_encrypted"]; leaked {
		t.Fatalf("webhook secret must not be leaked in JSON response")
	}
	hookID := int64(bindData["webhook_id"].(float64))
	if hookID <= 0 || mockGH.latestWebhookSecret(t, hookID) == "" {
		t.Fatalf("expected webhook to be registered on GitHub")
	}

	// Duplicate repository binding on same app must return 409 Conflict.
	dupBindResp, _ := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/repository", ownerKey, nil, map[string]any{
		"repo_full_name": "aseeke-dev/mailserver",
	})
	if dupBindResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on duplicate repository binding, got %d", dupBindResp.StatusCode)
	}

	// Cross-tenant isolation: other tenant gets 404 Not Found.
	crossResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/repository", otherKey, nil, nil)
	if crossResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found for cross-tenant repository lookup, got %d", crossResp.StatusCode)
	}
}

func TestGitHubWebhookPushTriggersAsyncDeploymentToReady(t *testing.T) {
	ts, _, w, mockGH := setupGitHubTestServer(t)
	ctx := context.Background()

	ownerKey, _, _ := onboardTenant(t, ts, "builder@zel.dev", "Ibrahim", "builder-ws")
	connectGitHubForTenant(t, ts, ownerKey)

	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", ownerKey, nil, map[string]string{
		"name":        "NexaMarket",
		"environment": "production",
	})
	appID := app["id"].(string)

	// Upload agent.yaml descriptor.
	manifestYAML := []byte(`
apiVersion: zel.dev/v1
application:
  name: NexaMarket
  version: 1.0.0
components:
  backend:
    type: compute
    runtime: python
    framework: fastapi
  database:
    type: database
    engine: postgresql
`)
	descResp, _ := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/descriptor", ownerKey, "application/yaml", nil, manifestYAML)
	if descResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created uploading descriptor, got %d", descResp.StatusCode)
	}

	// Bind repository and obtain registered webhook secret.
	_, bindData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/repository", ownerKey, nil, map[string]any{
		"repo_full_name": "aseeke-dev/nexamarket",
		"deploy_branch":  "main",
	})
	hookID := int64(bindData["webhook_id"].(float64))
	webhookSecret := mockGH.latestWebhookSecret(t, hookID)

	// Send signed GitHub push event for commit SHA on main.
	commitSHA := "a1b2c3d4e5f6789012345678901234567890abcd"
	pushPayload, _ := json.Marshal(map[string]any{
		"ref":   "refs/heads/main",
		"after": commitSHA,
		"repository": map[string]any{
			"id":        9001,
			"full_name": "aseeke-dev/nexamarket",
		},
		"pusher": map[string]any{
			"name":  "aseeke-dev",
			"email": "builder@zel.dev",
		},
	})
	sig := github.ComputeGitHubSignature(webhookSecret, pushPayload)

	whResp, whBytes := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/webhooks/github", "", "application/json", map[string]string{
		"X-GitHub-Event":      "push",
		"X-GitHub-Delivery":   "deliv-push-0001",
		"X-Hub-Signature-256": sig,
	}, pushPayload)
	if whResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from webhook receiver, got %d: %s", whResp.StatusCode, string(whBytes))
	}

	var whResult map[string]any
	_ = json.Unmarshal(whBytes, &whResult)
	if whResult["status"] != "processed" {
		t.Fatalf("expected webhook status 'processed', got %v", whResult)
	}
	deps := whResult["deployments"].([]any)
	if len(deps) != 1 {
		t.Fatalf("expected 1 triggered deployment, got %v", deps)
	}
	depID := deps[0].(map[string]any)["deployment_id"].(string)

	// Verify queued deployment carries exact commit_sha and github_webhook trigger_source.
	depGetResp, depData := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/deployments/"+depID, ownerKey, nil, nil)
	if depGetResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK fetching deployment, got %d", depGetResp.StatusCode)
	}
	if depData["commit_sha"] != commitSHA || depData["trigger_source"] != "github_webhook" {
		t.Fatalf("expected commit_sha=%s and trigger_source=github_webhook, got %v", commitSHA, depData)
	}

	// Process queued job via background worker and confirm end-to-end completion.
	processed, err := w.ProcessOne(ctx, "test-gh-worker")
	if err != nil || !processed {
		t.Fatalf("expected worker to process webhook deployment, processed=%v err=%v", processed, err)
	}

	finalDepResp, finalDep := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/deployments/"+depID, ownerKey, nil, nil)
	if finalDepResp.StatusCode != http.StatusOK || finalDep["status"] != "ready" {
		t.Fatalf("expected deployment status 'ready', got %v", finalDep)
	}
}

func TestGitHubWebhookSecurityFilteringDeduplicationAndDisconnect(t *testing.T) {
	ts, _, _, mockGH := setupGitHubTestServer(t)

	ownerKey, _, _ := onboardTenant(t, ts, "sec@zel.dev", "SecurityTester", "sec-ws")
	connectGitHubForTenant(t, ts, ownerKey)

	_, app := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications", ownerKey, nil, map[string]string{
		"name": "MailServer",
	})
	appID := app["id"].(string)

	_, bindData := doJSON(t, ts.Client(), http.MethodPost, ts.URL+"/v1/applications/"+appID+"/repository", ownerKey, nil, map[string]any{
		"repo_full_name": "aseeke-dev/mailserver",
		"deploy_branch":  "main",
	})
	hookID := int64(bindData["webhook_id"].(float64))
	secret := mockGH.latestWebhookSecret(t, hookID)

	makePush := func(ref, after string, deleted bool) []byte {
		b, _ := json.Marshal(map[string]any{
			"ref":     ref,
			"after":   after,
			"deleted": deleted,
			"repository": map[string]any{
				"id":        9002,
				"full_name": "aseeke-dev/mailserver",
			},
		})
		return b
	}

	// 1. Invalid HMAC signature -> 401 Unauthorized.
	payloadMain := makePush("refs/heads/main", "3333333333333333333333333333333333333333", false)
	badSigResp, _ := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/webhooks/github", "", "application/json", map[string]string{
		"X-GitHub-Event":      "push",
		"X-GitHub-Delivery":   "deliv-bad-sig",
		"X-Hub-Signature-256": "sha256=0000000000000000000000000000000000000000000000000000000000000000",
	}, payloadMain)
	if badSigResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized on invalid HMAC signature, got %d", badSigResp.StatusCode)
	}

	// 2. Non-deployment branch ('dev') -> 200 OK with status 'ignored'.
	payloadDev := makePush("refs/heads/dev", "4444444444444444444444444444444444444444", false)
	devResp, devBytes := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/webhooks/github", "", "application/json", map[string]string{
		"X-GitHub-Event":      "push",
		"X-GitHub-Delivery":   "deliv-dev-branch",
		"X-Hub-Signature-256": github.ComputeGitHubSignature(secret, payloadDev),
	}, payloadDev)
	var devResult map[string]any
	_ = json.Unmarshal(devBytes, &devResult)
	if devResp.StatusCode != http.StatusOK || devResult["status"] != "ignored" {
		t.Fatalf("expected non-deploy branch to be ignored, got status=%d body=%v", devResp.StatusCode, devResult)
	}

	// 3. Branch deletion event (null SHA) -> 200 OK with status 'ignored'.
	payloadDelete := makePush("refs/heads/main", "0000000000000000000000000000000000000000", true)
	delBranchResp, delBranchBytes := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/webhooks/github", "", "application/json", map[string]string{
		"X-GitHub-Event":      "push",
		"X-GitHub-Delivery":   "deliv-branch-delete",
		"X-Hub-Signature-256": github.ComputeGitHubSignature(secret, payloadDelete),
	}, payloadDelete)
	var delBranchResult map[string]any
	_ = json.Unmarshal(delBranchBytes, &delBranchResult)
	if delBranchResp.StatusCode != http.StatusOK || delBranchResult["status"] != "ignored" {
		t.Fatalf("expected branch deletion to be ignored, got status=%d body=%v", delBranchResp.StatusCode, delBranchResult)
	}

	// 4. Disable auto_deploy_enabled via PATCH -> push to main is ignored.
	disabled := false
	patchResp, _ := doJSON(t, ts.Client(), http.MethodPatch, ts.URL+"/v1/applications/"+appID+"/repository", ownerKey, nil, map[string]any{
		"auto_deploy_enabled": disabled,
	})
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK toggling auto_deploy_enabled, got %d", patchResp.StatusCode)
	}

	pausedResp, pausedBytes := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/webhooks/github", "", "application/json", map[string]string{
		"X-GitHub-Event":      "push",
		"X-GitHub-Delivery":   "deliv-auto-disabled",
		"X-Hub-Signature-256": github.ComputeGitHubSignature(secret, payloadMain),
	}, payloadMain)
	var pausedResult map[string]any
	_ = json.Unmarshal(pausedBytes, &pausedResult)
	if pausedResp.StatusCode != http.StatusOK || pausedResult["status"] != "ignored" {
		t.Fatalf("expected push while auto_deploy disabled to be ignored, got status=%d body=%v", pausedResp.StatusCode, pausedResult)
	}

	// Re-enable auto_deploy_enabled.
	enabled := true
	doJSON(t, ts.Client(), http.MethodPatch, ts.URL+"/v1/applications/"+appID+"/repository", ownerKey, nil, map[string]any{
		"auto_deploy_enabled": enabled,
	})

	// 5. Valid delivery followed by duplicate X-GitHub-Delivery replay -> only 1 deployment created.
	headers := map[string]string{
		"X-GitHub-Event":      "push",
		"X-GitHub-Delivery":   "deliv-dedup-test",
		"X-Hub-Signature-256": github.ComputeGitHubSignature(secret, payloadMain),
	}
	firstResp, firstBytes := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/webhooks/github", "", "application/json", headers, payloadMain)
	var firstResult map[string]any
	_ = json.Unmarshal(firstBytes, &firstResult)
	if firstResp.StatusCode != http.StatusOK || firstResult["status"] != "processed" {
		t.Fatalf("expected first delivery to be processed, got status=%d body=%v", firstResp.StatusCode, firstResult)
	}

	replayResp, replayBytes := doRaw(t, ts.Client(), http.MethodPost, ts.URL+"/v1/webhooks/github", "", "application/json", headers, payloadMain)
	var replayResult map[string]any
	_ = json.Unmarshal(replayBytes, &replayResult)
	if replayResp.StatusCode != http.StatusOK || replayResult["status"] != "duplicate" {
		t.Fatalf("expected duplicate delivery to return status 'duplicate', got status=%d body=%v", replayResp.StatusCode, replayResult)
	}

	_, listDeps := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/deployments", ownerKey, nil, nil)
	if listDeps["count"].(float64) != 1 {
		t.Fatalf("expected exactly 1 deployment after deduplicated replay, got %v", listDeps["count"])
	}

	// 6. Disconnect repository -> removes remote webhook and deletes local binding.
	discResp, _ := doJSON(t, ts.Client(), http.MethodDelete, ts.URL+"/v1/applications/"+appID+"/repository", ownerKey, nil, nil)
	if discResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 No Content disconnecting repository, got %d", discResp.StatusCode)
	}

	afterDiscResp, _ := doJSON(t, ts.Client(), http.MethodGet, ts.URL+"/v1/applications/"+appID+"/repository", ownerKey, nil, nil)
	if afterDiscResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found after disconnecting repository, got %d", afterDiscResp.StatusCode)
	}
}
