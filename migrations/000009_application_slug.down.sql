DROP INDEX IF EXISTS applications_workspace_slug_uq;
ALTER TABLE applications DROP COLUMN IF EXISTS slug;
