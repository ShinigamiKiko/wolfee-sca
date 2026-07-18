ALTER TABLE projects
    DROP COLUMN IF EXISTS governance_revision,
    DROP COLUMN IF EXISTS governance_updated_by,
    DROP COLUMN IF EXISTS governance_updated_at;
