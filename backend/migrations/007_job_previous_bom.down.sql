DROP INDEX IF EXISTS jobs_previous_bom_idx;
ALTER TABLE jobs DROP COLUMN IF EXISTS previous_bom_uuid;
