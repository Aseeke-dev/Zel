CREATE TABLE IF NOT EXISTS agent_clients (
    id                      TEXT PRIMARY KEY,
    workspace_id            TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name                    TEXT NOT NULL,
    description             TEXT NOT NULL DEFAULT '',
    status                  TEXT NOT NULL DEFAULT 'active'
                            CHECK (status IN ('active', 'suspended', 'revoked')),
    allowed_application_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    scopes                  JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by              TEXT NOT NULL REFERENCES developers(id) ON DELETE RESTRICT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at              TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_clients_workspace_status
    ON agent_clients (workspace_id, status);

CREATE TABLE IF NOT EXISTS agent_credentials (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    agent_id     TEXT NOT NULL REFERENCES agent_clients(id) ON DELETE CASCADE,
    label        TEXT NOT NULL DEFAULT 'default',
    key_prefix   TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,
    expires_at   TIMESTAMPTZ NULL,
    revoked_at   TIMESTAMPTZ NULL,
    last_used_at TIMESTAMPTZ NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_agent_credentials_agent
    ON agent_credentials (workspace_id, agent_id);

CREATE INDEX IF NOT EXISTS idx_agent_credentials_active_hash
    ON agent_credentials (key_hash)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS agent_delegations (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    agent_id     TEXT NOT NULL REFERENCES agent_clients(id) ON DELETE CASCADE,
    principal_id TEXT NOT NULL REFERENCES developers(id) ON DELETE CASCADE,
    scopes       JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by   TEXT NOT NULL REFERENCES developers(id) ON DELETE RESTRICT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at   TIMESTAMPTZ NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_delegations_active_principal
    ON agent_delegations (workspace_id, agent_id, principal_id)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_agent_delegations_agent
    ON agent_delegations (workspace_id, agent_id, created_at DESC);
