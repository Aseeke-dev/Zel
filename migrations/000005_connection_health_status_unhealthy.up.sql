ALTER TABLE connections
    DROP CONSTRAINT IF EXISTS connections_health_status_check;

ALTER TABLE connections
    ADD CONSTRAINT connections_health_status_check
    CHECK (health_status IN ('unknown', 'healthy', 'degraded', 'unreachable', 'unhealthy'));
