-- 000005_execution_gateway.up.sql
-- Adds per-capability execution limits (timeout_ms, rate_limit_rpm) and the Data Plane executions table.

ALTER TABLE capabilities
    ADD COLUMN IF NOT EXISTS timeout_ms INTEGER NOT NULL DEFAULT 15000
        CHECK (timeout_ms >= 100 AND timeout_ms <= 60000),
    ADD COLUMN IF NOT EXISTS rate_limit_rpm INTEGER NULL
        CHECK (rate_limit_rpm IS NULL OR rate_limit_rpm > 0);

CREATE TABLE IF NOT EXISTS executions (
    id                      TEXT PRIMARY KEY,
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    application_id          TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    version_id              TEXT NULL REFERENCES application_versions(id) ON DELETE SET NULL,
    capability_id           TEXT NOT NULL REFERENCES capabilities(id) ON DELETE CASCADE,
    request_id              TEXT NOT NULL DEFAULT '',
    actor_type              TEXT NOT NULL CHECK (actor_type IN ('developer', 'agent', 'system')),
    actor_id                TEXT NOT NULL,
    principal_id            TEXT NULL,
    mode                    TEXT NOT NULL DEFAULT 'live' CHECK (mode IN ('live', 'test')),
    status                  TEXT NOT NULL CHECK (status IN ('pending_confirmation', 'succeeded', 'failed', 'denied', 'timed_out')),
    confirmation_token_hash TEXT NULL,
    upstream_status_code    INTEGER NULL,
    latency_ms              BIGINT NOT NULL DEFAULT 0,
    error_code              TEXT NULL,
    error_message           TEXT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at            TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_executions_workspace_created
    ON executions (workspace_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_executions_workspace_app_created
    ON executions (workspace_id, application_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_executions_workspace_cap_created
    ON executions (workspace_id, capability_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_executions_workspace_status
    ON executions (workspace_id, status);