-- 1. Developer accounts
CREATE TABLE IF NOT EXISTS developers (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Workspaces (Primary multi-tenant isolation & quota boundary)
CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    owner_id TEXT NOT NULL REFERENCES developers(id) ON DELETE RESTRICT,
    max_applications INT NOT NULL DEFAULT 5,
    requests_per_sec DOUBLE PRECISION NOT NULL DEFAULT 10.0,
    burst_size INT NOT NULL DEFAULT 20,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Workspace membership & roles
CREATE TABLE IF NOT EXISTS workspace_members (
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    developer_id TEXT NOT NULL REFERENCES developers(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workspace_id, developer_id)
);

CREATE INDEX IF NOT EXISTS idx_workspace_members_developer ON workspace_members(developer_id);

-- 4. Hashed CLI/API credentials bound to a developer and workspace
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    developer_id TEXT NOT NULL REFERENCES developers(id) ON DELETE CASCADE,
    key_hash TEXT NOT NULL UNIQUE,
    prefix TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_api_keys_workspace ON api_keys(workspace_id);

-- 5. Logical applications owned by a workspace
CREATE TABLE IF NOT EXISTS applications (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    created_by TEXT NOT NULL REFERENCES developers(id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    environment TEXT NOT NULL CHECK (environment IN ('development', 'staging', 'production')),
    status TEXT NOT NULL CHECK (status IN ('draft', 'active', 'suspended', 'archived')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (workspace_id, name)
);

CREATE INDEX IF NOT EXISTS idx_applications_workspace_created ON applications(workspace_id, created_at ASC);

-- 6. Application-level ownership & collaborator membership
CREATE TABLE IF NOT EXISTS application_members (
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    developer_id TEXT NOT NULL REFERENCES developers(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'maintainer', 'viewer')),
    added_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (application_id, developer_id)
);

CREATE INDEX IF NOT EXISTS idx_application_members_developer ON application_members(developer_id);

-- 7. Immutable application version history & manifest snapshots
CREATE TABLE IF NOT EXISTS application_versions (
    id TEXT PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    version_number INT NOT NULL,
    semantic_version TEXT NOT NULL DEFAULT '0.1.0',
    schema_version TEXT NOT NULL DEFAULT 'zel.dev/v1',
    manifest_yaml TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL REFERENCES developers(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (application_id, version_number)
);

CREATE INDEX IF NOT EXISTS idx_application_versions_app ON application_versions(application_id, version_number DESC);

-- 8. Independently managed components (backend, database, storage, worker) grouped under an app
CREATE TABLE IF NOT EXISTS application_components (
    id TEXT PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    version_id TEXT NOT NULL REFERENCES application_versions(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    component_type TEXT NOT NULL CHECK (component_type IN ('backend', 'database', 'storage', 'worker')),
    runtime TEXT NOT NULL DEFAULT '',
    framework TEXT NOT NULL DEFAULT '',
    config JSONB NOT NULL DEFAULT '{}'::jsonb,
    provider_binding JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'configured',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (version_id, name)
);

CREATE INDEX IF NOT EXISTS idx_application_components_app_ver ON application_components(application_id, version_id);

-- 9. Asynchronous deployment attempts tracked separately from application metadata
CREATE TABLE IF NOT EXISTS deployments (
    id TEXT PRIMARY KEY,
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    version_id TEXT NOT NULL REFERENCES application_versions(id) ON DELETE RESTRICT,
    environment TEXT NOT NULL CHECK (environment IN ('development', 'staging', 'production')),
    status TEXT NOT NULL CHECK (status IN (
        'queued', 'validating', 'provisioning', 'deploying',
        'health_check', 'ready', 'failed', 'cancelling', 'cancelled', 'deleting'
    )),
    error_message TEXT NOT NULL DEFAULT '',
    triggered_by TEXT NOT NULL REFERENCES developers(id) ON DELETE RESTRICT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_deployments_app_started ON deployments(application_id, started_at DESC);