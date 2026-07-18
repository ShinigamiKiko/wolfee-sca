DROP INDEX IF EXISTS jobs_project_created_idx;
ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_status_check;
ALTER TABLE boms DROP CONSTRAINT IF EXISTS boms_status_check;
