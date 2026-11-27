DROP TABLE IF EXISTS deployment_logs;
DROP TABLE IF EXISTS deployment_jobs;

DROP INDEX IF EXISTS idx_deployments_app_idempotency_key;

ALTER TABLE deployments
    DROP COLUMN IF EXISTS idempotency_key;