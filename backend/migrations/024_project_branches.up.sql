-- Branch-aware artifact streams. Existing project data is assigned to a
-- generated default "main" branch so every pre-024 API call keeps working.

CREATE TABLE project_branches (
    uuid         TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
    project_uuid TEXT NOT NULL REFERENCES projects(uuid) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    is_default   BOOLEAN NOT NULL DEFAULT false,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX project_branches_project_name_uidx
    ON project_branches(project_uuid, lower(name));
CREATE UNIQUE INDEX project_branches_one_default_uidx
    ON project_branches(project_uuid) WHERE is_default;
CREATE INDEX project_branches_project_idx
    ON project_branches(project_uuid);

INSERT INTO project_branches (project_uuid, name, is_default, created_at)
SELECT uuid, 'main', true, created_at FROM projects;

ALTER TABLE boms ADD COLUMN branch_uuid TEXT;
UPDATE boms b
SET branch_uuid = pb.uuid
FROM project_branches pb
WHERE pb.project_uuid = b.project_uuid AND pb.is_default;
ALTER TABLE boms ALTER COLUMN branch_uuid SET NOT NULL;
ALTER TABLE boms ADD CONSTRAINT boms_branch_uuid_fk
    FOREIGN KEY (branch_uuid) REFERENCES project_branches(uuid) ON DELETE CASCADE;

ALTER TABLE jobs ADD COLUMN branch_uuid TEXT;
UPDATE jobs j
SET branch_uuid = b.branch_uuid
FROM boms b
WHERE b.uuid = j.bom_uuid;
ALTER TABLE jobs ALTER COLUMN branch_uuid SET NOT NULL;
ALTER TABLE jobs ADD CONSTRAINT jobs_branch_uuid_fk
    FOREIGN KEY (branch_uuid) REFERENCES project_branches(uuid) ON DELETE CASCADE;

ALTER TABLE image_scans ADD COLUMN branch_uuid TEXT;
UPDATE image_scans i
SET branch_uuid = pb.uuid
FROM project_branches pb
WHERE pb.project_uuid = i.project_uuid AND pb.is_default;
ALTER TABLE image_scans ALTER COLUMN branch_uuid SET NOT NULL;
ALTER TABLE image_scans ADD CONSTRAINT image_scans_branch_uuid_fk
    FOREIGN KEY (branch_uuid) REFERENCES project_branches(uuid) ON DELETE CASCADE;

DROP INDEX IF EXISTS boms_one_active_per_project_uidx;
CREATE UNIQUE INDEX boms_one_active_per_branch_uidx
    ON boms(project_uuid, branch_uuid)
    WHERE status = 'ACTIVE';

CREATE INDEX boms_project_branch_uploaded_idx
    ON boms(project_uuid, branch_uuid, uploaded_at DESC);
CREATE INDEX jobs_project_branch_created_idx
    ON jobs(project_uuid, branch_uuid, created_at DESC);
CREATE INDEX image_scans_project_branch_uploaded_idx
    ON image_scans(project_uuid, branch_uuid, uploaded_at DESC);
