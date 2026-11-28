-- 000004_github_integrations.up.sql
-- Stores workspace-scoped GitHub OAuth connections, per-application repository bindings,
-- webhook delivery deduplication records, and deployment commit metadata.

CREATE TABLE IF NOT EXISTS github_connections (
    id                      TEXT PRIMARY KEY,
    workspace_id            TEXT NOT NULL UNIQUE REFERENCES workspaces(id) ON DELETE CASCADE,
    connected_by            TEXT NOT NULL REFERENCES developers(id) ON DELETE CASCADE,
    github_user_id          BIGINT NOT NULL,
    github_login            TEXT NOT NULL,
    avatar_url              TEXT NOT NULL DEFAULT '',
    scopes                  TEXT NOT NULL DEFAULT '',
    access_token_encrypted  TEXT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS application_repositories (
    id                        TEXT PRIMARY KEY,
    application_id            TEXT NOT NULL UNIQUE REFERENCES applications(id) ON DELETE CASCADE,
    workspace_id              TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    github_connection_id      TEXT NOT NULL REFERENCES github_connections(id) ON DELETE CASCADE,
    repo_id                   BIGINT NOT NULL,
    repo_full_name            TEXT NOT NULL,
    default_branch            TEXT NOT NULL DEFAULT 'main',
    deploy_branch             TEXT NOT NULL DEFAULT 'main',
    root_directory            TEXT NOT NULL DEFAULT '.',
    auto_deploy_enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    webhook_id                BIGINT NOT NULL DEFAULT 0,
    webhook_secret_encrypted  TEXT NOT NULL,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_app_repos_repo_full_name
    ON application_repositories (repo_full_name);

CREATE INDEX IF NOT EXISTS idx_app_repos_workspace_id
    ON application_repositories (workspace_id);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    delivery_id     TEXT PRIMARY KEY,
    event_type      TEXT NOT NULL,
    repo_full_name  TEXT NOT NULL DEFAULT '',
    branch          TEXT NOT NULL DEFAULT '',
    commit_sha      TEXT NOT NULL DEFAULT '',
    application_id  TEXT REFERENCES applications(id) ON DELETE SET NULL,
    deployment_id   TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL CHECK (status IN ('processed', 'ignored', 'rejected')),
    reason          TEXT NOT NULL DEFAULT '',
    received_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_app_id
    ON webhook_deliveries (application_id, received_at DESC);

ALTER TABLE deployments
    ADD COLUMN IF NOT EXISTS commit_sha TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS trigger_source TEXT NOT NULL DEFAULT 'manual';