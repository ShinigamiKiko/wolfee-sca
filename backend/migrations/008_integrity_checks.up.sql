-- Enforce constrained enum-like status values and strengthen queue lookup paths.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'boms_status_check'
    ) THEN
        ALTER TABLE boms
            ADD CONSTRAINT boms_status_check
            CHECK (status IN ('ACTIVE','SUPERSEDED','PARTIAL','FAILED'));
    END IF;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'jobs_status_check'
    ) THEN
        ALTER TABLE jobs
            ADD CONSTRAINT jobs_status_check
            CHECK (status IN ('PENDING','PROCESSING','DONE','FAILED'));
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS jobs_project_created_idx ON jobs(project_uuid, created_at DESC);
CREATE INDEX IF NOT EXISTS findings_bom_uuid_idx ON findings(bom_uuid);
CREATE INDEX IF NOT EXISTS components_bom_uuid_idx ON components(bom_uuid);
