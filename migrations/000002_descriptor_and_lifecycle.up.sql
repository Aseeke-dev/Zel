-- 1. Remove the legacy constraint before migrating status values to the new lifecycle states.
ALTER TABLE applications
    DROP CONSTRAINT IF EXISTS applications_status_check;

UPDATE applications SET status = 'created' WHERE status = 'draft';
UPDATE applications SET status = 'deployed' WHERE status = 'active';
UPDATE applications SET status = 'deleted' WHERE status = 'archived';

-- 2. Enforce the explicit Week 3 application lifecycle states in PostgreSQL
ALTER TABLE applications
    ALTER COLUMN status SET DEFAULT 'created',
    ADD CONSTRAINT applications_status_check CHECK (
        status IN (
            'created',
            'configured',
            'ready_for_deployment',
            'deployed',
            'failed',
            'suspended',
            'deleted'
        )
    );

-- 3. Allow 'compute' from agent.yaml alongside 'backend', 'database', 'storage', and 'worker'
ALTER TABLE application_components
    DROP CONSTRAINT IF EXISTS application_components_component_type_check;

ALTER TABLE application_components
    ADD CONSTRAINT application_components_component_type_check CHECK (
        component_type IN ('compute', 'backend', 'database', 'storage', 'worker')
    );

-- 4. Store normalized discovery, interface, and capability snapshots on each immutable version
ALTER TABLE application_versions
    ADD COLUMN IF NOT EXISTS discovery JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS interfaces JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS capabilities JSONB NOT NULL DEFAULT '[]'::jsonb;