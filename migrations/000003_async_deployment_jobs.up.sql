-- 1. Support idempotent deployment requests per application
ALTER TABLE deployments
    ADD COLUMN IF NOT EXISTS idempotency_key TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_deployments_app_idempotency_key
    ON deployments (application_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL AND idempotency_key <> '';

-- Ensure deployments.status enforces all explicit deployment lifecycle states
ALTER TABLE deployments
    DROP CONSTRAINT IF EXISTS deployments_status_check;

ALTER TABLE deployments
    ADD CONSTRAINT deployments_status_check CHECK (
        status IN (
            'queued',
            'validating',
            'provisioning',
            'deploying',
            'health_check',
            'ready',
            'failed',
            'cancelling',
            'cancelled',
            'deleting'
        )
    );

-- 2. Durable PostgreSQL-backed deployment job queue
CREATE TABLE IF NOT EXISTS deployment_jobs (
    id               TEXT PRIMARY KEY,
    deployment_id    TEXT NOT NULL UNIQUE REFERENCES deployments(id) ON DELETE CASCADE,
    application_id   TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    version_id       TEXT NOT NULL REFERENCES application_versions(id) ON DELETE CASCADE,
    status           TEXT NOT NULL DEFAULT 'pending'
                         CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    attempts         INT NOT NULL DEFAULT 0,
    max_attempts     INT NOT NULL DEFAULT 3,
    locked_by        TEXT NOT NULL DEFAULT '',
    lease_expires_at TIMESTAMPTZ,
    last_error       TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at     TIMESTAMPTZ
);

-- Fast partial indexes for FOR UPDATE SKIP LOCKED worker claims and expired-lease recovery
CREATE INDEX IF NOT EXISTS idx_deployment_jobs_claimable
    ON deployment_jobs (created_at ASC)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_deployment_jobs_running_lease
    ON deployment_jobs (lease_expires_at ASC)
    WHERE status = 'running';

-- 3. Append-only deployment execution logs for developer diagnostics
CREATE TABLE IF NOT EXISTS deployment_logs (
    id            TEXT PRIMARY KEY,
    deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    level         TEXT NOT NULL DEFAULT 'info'
                      CHECK (level IN ('info', 'warn', 'error')),
    stage         TEXT NOT NULL,
    message       TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_deployment_logs_deployment_created
    ON deployment_logs (deployment_id, created_at ASC);