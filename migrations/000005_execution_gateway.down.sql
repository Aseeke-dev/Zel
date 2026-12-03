-- 000005_execution_gateway.down.sql

DROP TABLE IF EXISTS executions;

ALTER TABLE capabilities
    DROP COLUMN IF EXISTS rate_limit_rpm,
    DROP COLUMN IF EXISTS timeout_ms;