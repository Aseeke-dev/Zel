DROP INDEX IF EXISTS idx_audit_events_execution;
DROP INDEX IF EXISTS idx_audit_events_workspace_created;
DROP INDEX IF EXISTS idx_executions_pending_confirmation;
ALTER TABLE executions
    DROP COLUMN IF EXISTS confirmation_expires_at,
    DROP COLUMN IF EXISTS arguments;
