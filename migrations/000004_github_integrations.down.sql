-- 000004_github_integrations.down.sql

ALTER TABLE deployments
    DROP COLUMN IF EXISTS trigger_source,
    DROP COLUMN IF EXISTS commit_sha;

DROP TABLE IF EXISTS webhook_deliveries;
DROP TABLE IF EXISTS application_repositories;
DROP TABLE IF EXISTS github_connections;