-- 1. Retire hosting-era tables from 000003
DROP TABLE IF EXISTS deployment_logs CASCADE;
DROP TABLE IF EXISTS deployment_jobs CASCADE;
DROP TABLE IF EXISTS deployments CASCADE;
DROP TABLE IF EXISTS application_components CASCADE;

-- 2. Transition applications.status to the interoperability lifecycle:
--    draft -> configured -> published -> disabled
DO $$
DECLARE
    constraint_name text;
BEGIN
    FOR constraint_name IN
        SELECT c.conname
        FROM pg_constraint c
        JOIN pg_class t ON c.conrelid = t.oid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        WHERE t.relname = 'applications'
          AND n.nspname = current_schema()
          AND c.contype = 'c'
          AND pg_get_constraintdef(c.oid) ILIKE '%status%'
    LOOP
        EXECUTE format('ALTER TABLE applications DROP CONSTRAINT IF EXISTS %I', constraint_name);
    END LOOP;
END $$;

UPDATE applications
SET status = CASE
    WHEN status IN ('created', 'draft') THEN 'draft'
    WHEN status IN ('configured', 'ready_for_deployment') THEN 'configured'
    WHEN status IN ('running', 'published') THEN 'published'
    ELSE 'disabled'
END;

ALTER TABLE applications
    ALTER COLUMN status SET DEFAULT 'draft',
    ADD CONSTRAINT applications_status_check
        CHECK (status IN ('draft', 'configured', 'published', 'disabled'));

-- 3. Encrypted Credential Vault (opaque vault:// references; raw secrets never leave the vault)
CREATE TABLE IF NOT EXISTS credentials (
    id                TEXT PRIMARY KEY,
    workspace_id      TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    application_id    TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    vault_ref         TEXT NOT NULL UNIQUE,
    credential_type   TEXT NOT NULL CHECK (credential_type IN ('api_key', 'bearer', 'basic', 'oauth2')),
    encrypted_payload TEXT NOT NULL,
    key_hint          TEXT NOT NULL DEFAULT '',
    rotated_at        TIMESTAMPTZ NULL,
    revoked_at        TIMESTAMPTZ NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_credentials_workspace_app
    ON credentials(workspace_id, application_id);

-- 4. Upstream Business Connections (REST/OpenAPI or existing MCP server)
CREATE TABLE IF NOT EXISTS connections (
    id              TEXT PRIMARY KEY,
    workspace_id    TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    application_id  TEXT NOT NULL UNIQUE REFERENCES applications(id) ON DELETE CASCADE,
    protocol        TEXT NOT NULL CHECK (protocol IN ('rest', 'mcp')),
    transport       TEXT NOT NULL DEFAULT 'http' CHECK (transport IN ('http', 'streamable_http', 'sse')),
    base_url        TEXT NOT NULL,
    network_mode    TEXT NOT NULL DEFAULT 'public' CHECK (network_mode IN ('public', 'private_connector')),
    auth_type       TEXT NOT NULL DEFAULT 'none' CHECK (auth_type IN ('none', 'api_key', 'bearer', 'basic', 'oauth2')),
    auth_config     JSONB NOT NULL DEFAULT '{}'::jsonb,
    credential_id   TEXT NULL REFERENCES credentials(id) ON DELETE SET NULL,
    health_status   TEXT NOT NULL DEFAULT 'unknown' CHECK (health_status IN ('unknown', 'healthy', 'degraded', 'unreachable')),
    last_error      TEXT NOT NULL DEFAULT '',
    last_checked_at TIMESTAMPTZ NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_connections_workspace_id
    ON connections(workspace_id);

-- 5. Canonical Capabilities (disabled & draft by default until reviewed by developer)
CREATE TABLE IF NOT EXISTS capabilities (
    id                    TEXT PRIMARY KEY,
    workspace_id          TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    application_id        TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    version_id            TEXT NULL REFERENCES application_versions(id) ON DELETE SET NULL,
    name                  TEXT NOT NULL,
    description           TEXT NOT NULL DEFAULT '',
    source_protocol       TEXT NOT NULL CHECK (source_protocol IN ('rest', 'mcp')),
    execution_mapping     JSONB NOT NULL DEFAULT '{}'::jsonb,
    input_schema          JSONB NOT NULL DEFAULT '{"type":"object","properties":{}}'::jsonb,
    output_schema         JSONB NOT NULL DEFAULT '{}'::jsonb,
    required_permissions  JSONB NOT NULL DEFAULT '[]'::jsonb,
    risk_level            TEXT NOT NULL DEFAULT 'low' CHECK (risk_level IN ('low', 'medium', 'high')),
    confirmation_required BOOLEAN NOT NULL DEFAULT FALSE,
    enabled               BOOLEAN NOT NULL DEFAULT FALSE,
    status                TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'approved', 'disabled')),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_capabilities_app_name UNIQUE (application_id, name)
);

CREATE INDEX IF NOT EXISTS idx_capabilities_workspace_app
    ON capabilities(workspace_id, application_id);

CREATE INDEX IF NOT EXISTS idx_capabilities_discovery
    ON capabilities(workspace_id, enabled, status);

-- 6. Immutable Security & Execution Audit Events
CREATE TABLE IF NOT EXISTS audit_events (
    id             TEXT PRIMARY KEY,
    workspace_id   TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    application_id TEXT NULL REFERENCES applications(id) ON DELETE SET NULL,
    capability_id  TEXT NULL REFERENCES capabilities(id) ON DELETE SET NULL,
    actor_type     TEXT NOT NULL CHECK (actor_type IN ('developer', 'agent', 'system')),
    actor_id       TEXT NOT NULL,
    action         TEXT NOT NULL,
    decision       TEXT NOT NULL DEFAULT 'allow' CHECK (decision IN ('allow', 'deny', 'n/a')),
    outcome        TEXT NOT NULL DEFAULT 'success' CHECK (outcome IN ('success', 'failure', 'error')),
    metadata       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_events_workspace_created
    ON audit_events(workspace_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_app_created
    ON audit_events(application_id, created_at DESC);