-- migrations/002_project_slug.up.sql
-- Add slug column to projects for human-readable, stable project identifiers.
-- Slugs are used in CI/CD pipelines and API URLs instead of UUIDs.

ALTER TABLE projects ADD COLUMN IF NOT EXISTS slug TEXT NOT NULL DEFAULT '';

-- Backfill existing rows: derive slug from name
-- "My Backend Service" → "my-backend-service"
UPDATE projects
SET slug = lower(
    regexp_replace(
        regexp_replace(trim(name), '[^a-zA-Z0-9\-_ .]', '', 'g'),
        '[\s_\.]+', '-', 'g'
    )
)
WHERE slug = '';

-- Make slug unique (required for /api/v1/project/{slug} lookups)
CREATE UNIQUE INDEX IF NOT EXISTS projects_slug_uidx ON projects(slug);
