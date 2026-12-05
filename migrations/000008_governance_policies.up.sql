-- migrations/000008_governance_policies.up.sql
-- Adds fine-grained workspace, application, capability, and agent governance policies (`pol_...`).

CREATE TABLE IF NOT EXISTS policies (
    id                   TEXT PRIMARY KEY,
    workspace_id         TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name                 TEXT NOT NULL,
    scope_type           TEXT NOT NULL
                         CHECK (scope_type IN ('workspace', 'application', 'capability', 'agent')),
    target_id            TEXT NULL,
    agent_id             TEXT NULL REFERENCES agent_clients(id) ON DELETE CASCADE,
    effect               TEXT NOT NULL
                         CHECK (effect IN ('allow', 'deny')),
    allowed_scopes       JSONB NOT NULL DEFAULT '[]'::jsonb,
    require_confirmation BOOLEAN NOT NULL DEFAULT FALSE,
    rate_limit_rpm       INTEGER NULL CHECK (rate_limit_rpm IS NULL OR rate_limit_rpm > 0),
    enabled              BOOLEAN NOT NULL DEFAULT TRUE,
    created_by           TEXT NOT NULL REFERENCES developers(id) ON DELETE RESTRICT,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_policies_workspace_enabled
    ON policies (workspace_id, enabled);

CREATE INDEX IF NOT EXISTS idx_policies_workspace_agent
    ON policies (workspace_id, agent_id)
    WHERE enabled = TRUE;

CREATE INDEX IF NOT EXISTS idx_policies_workspace_scope_target
    ON policies (workspace_id, scope_type, target_id)
    WHERE enabled = TRUE;