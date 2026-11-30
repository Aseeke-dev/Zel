DROP TABLE IF EXISTS audit_events CASCADE;
DROP TABLE IF EXISTS capabilities CASCADE;
DROP TABLE IF EXISTS connections CASCADE;
DROP TABLE IF EXISTS credentials CASCADE;

ALTER TABLE applications
    DROP CONSTRAINT IF EXISTS applications_status_check,
    ALTER COLUMN status SET DEFAULT 'created';