DROP INDEX IF EXISTS image_scans_project_branch_uploaded_idx;
DROP INDEX IF EXISTS jobs_project_branch_created_idx;
DROP INDEX IF EXISTS boms_project_branch_uploaded_idx;
DROP INDEX IF EXISTS boms_one_active_per_branch_uidx;

-- A project may have one active BOM per branch. Keep only its newest active
-- BOM before restoring the old one-active-per-project invariant.
WITH ranked AS (
    SELECT uuid,
           row_number() OVER (PARTITION BY project_uuid ORDER BY uploaded_at DESC) AS rn
    FROM boms
    WHERE status = 'ACTIVE'
)
UPDATE boms SET status='SUPERSEDED'
WHERE uuid IN (SELECT uuid FROM ranked WHERE rn > 1);

ALTER TABLE image_scans DROP COLUMN IF EXISTS branch_uuid;
ALTER TABLE jobs DROP COLUMN IF EXISTS branch_uuid;
ALTER TABLE boms DROP COLUMN IF EXISTS branch_uuid;
DROP TABLE IF EXISTS project_branches;

CREATE UNIQUE INDEX IF NOT EXISTS boms_one_active_per_project_uidx
    ON boms(project_uuid)
    WHERE status = 'ACTIVE';
