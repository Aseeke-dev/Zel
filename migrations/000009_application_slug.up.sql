ALTER TABLE applications ADD COLUMN IF NOT EXISTS slug TEXT;

UPDATE applications
SET slug = lower(regexp_replace(regexp_replace(name, '[^a-zA-Z0-9]+', '-', 'g'), '^-|-$', '', 'g'))
WHERE slug IS NULL OR btrim(slug) = '';

ALTER TABLE applications ALTER COLUMN slug SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS applications_workspace_slug_uq
ON applications(workspace_id, slug);
