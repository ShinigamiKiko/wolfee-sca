-- Preserve previous active BOM at upload time so worker diff is stable.
ALTER TABLE jobs
    ADD COLUMN IF NOT EXISTS previous_bom_uuid TEXT REFERENCES boms(uuid) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS jobs_previous_bom_idx ON jobs(previous_bom_uuid);
