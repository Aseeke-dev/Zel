ALTER TABLE application_versions
    DROP COLUMN IF EXISTS capabilities,
    DROP COLUMN IF EXISTS interfaces,
    DROP COLUMN IF EXISTS discovery;

ALTER TABLE application_components
    DROP CONSTRAINT IF EXISTS application_components_component_type_check;

UPDATE application_components SET component_type = 'backend' WHERE component_type = 'compute';

ALTER TABLE application_components
    ADD CONSTRAINT application_components_component_type_check CHECK (
        component_type IN ('backend', 'database', 'storage', 'worker')
    );

ALTER TABLE applications
    DROP CONSTRAINT IF EXISTS applications_status_check;

UPDATE applications SET status = 'draft' WHERE status IN ('created', 'configured', 'ready_for_deployment', 'failed');
UPDATE applications SET status = 'active' WHERE status = 'deployed';
UPDATE applications SET status = 'archived' WHERE status = 'deleted';

ALTER TABLE applications
    ALTER COLUMN status SET DEFAULT 'draft',
    ADD CONSTRAINT applications_status_check CHECK (
        status IN ('draft', 'active', 'suspended', 'archived')
    );