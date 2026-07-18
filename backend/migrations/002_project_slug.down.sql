-- migrations/002_project_slug.down.sql
DROP INDEX IF EXISTS projects_slug_uidx;
ALTER TABLE projects DROP COLUMN IF EXISTS slug;
