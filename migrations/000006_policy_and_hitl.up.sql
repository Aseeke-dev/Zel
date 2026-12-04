ALTER TABLE executions
    ADD COLUMN IF NOT EXISTS arguments JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS confirmation_expires_at TIMESTAMPTZ NULL;

CREATE INDEX IF NOT EXISTS idx_executions_pending_confirmation
    ON executions (workspace_id, id)
    WHERE status = 'pending_confirmation';

ALTER TABLE api_keys
    ADD COLUMN IF NOT EXISTS scopes JSONB NOT NULL DEFAULT '["*"]'::jsonb,
    ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ NULL;

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    application_id TEXT NULL REFERENCES applications(id) ON DELETE SET NULL,
    capability_id TEXT NULL REFERENCES capabilities(id) ON DELETE SET NULL,
    execution_id TEXT NULL REFERENCES executions(id) ON DELETE SET NULL,
    request_id TEXT NOT NULL DEFAULT '',
    actor_type TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    decision TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL DEFAULT '',
    upstream_status_code INTEGER NULL,
    latency_ms BIGINT NOT NULL DEFAULT 0,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS application_id TEXT NULL,
    ADD COLUMN IF NOT EXISTS capability_id TEXT NULL,
    ADD COLUMN IF NOT EXISTS execution_id TEXT NULL,
    ADD COLUMN IF NOT EXISTS request_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS decision TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS outcome TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS upstream_status_code INTEGER NULL,
    ADD COLUMN IF NOT EXISTS latency_ms BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_audit_events_workspace_created
    ON audit_events (workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_execution
    ON audit_events (workspace_id, execution_id);
