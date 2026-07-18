-- SonarQube-style project permissions plus automatic cleanup of inactive branches.

ALTER TABLE projects
    ADD COLUMN branch_retention_days INTEGER;
ALTER TABLE projects
    ADD CONSTRAINT projects_branch_retention_days_chk
    CHECK (branch_retention_days IS NULL OR branch_retention_days IN (1,5,15,30));

ALTER TABLE project_branches
    ADD COLUMN last_activity_at TIMESTAMPTZ;
UPDATE project_branches pb
SET last_activity_at = GREATEST(
    pb.created_at,
    COALESCE((SELECT MAX(b.uploaded_at) FROM boms b WHERE b.branch_uuid=pb.uuid), pb.created_at),
    COALESCE((SELECT MAX(i.uploaded_at) FROM image_scans i WHERE i.branch_uuid=pb.uuid), pb.created_at)
);
ALTER TABLE project_branches ALTER COLUMN last_activity_at SET NOT NULL;
ALTER TABLE project_branches ALTER COLUMN last_activity_at SET DEFAULT NOW();
CREATE INDEX project_branches_cleanup_idx
    ON project_branches(project_uuid, is_default, last_activity_at);

CREATE TABLE project_team_permissions (
    project_uuid TEXT NOT NULL REFERENCES projects(uuid) ON DELETE CASCADE,
    team_id      BIGINT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    permission   TEXT NOT NULL CHECK (permission IN (
        'BROWSE','SCAN','TRIAGE','MANAGE_POLICY','MANAGE_BRANCHES','ADMIN'
    )),
    PRIMARY KEY (project_uuid, team_id, permission)
);
CREATE INDEX project_team_permissions_team_idx
    ON project_team_permissions(team_id, project_uuid);

-- Preserve the old binary ACL semantics: every previously attached team keeps
-- full project access until an administrator narrows it explicitly.
INSERT INTO project_team_permissions(project_uuid, team_id, permission)
SELECT pa.project_uuid, pa.team_id, p.permission
FROM project_access pa
CROSS JOIN (VALUES
    ('BROWSE'),('SCAN'),('TRIAGE'),('MANAGE_POLICY'),('MANAGE_BRANCHES'),('ADMIN')
) AS p(permission)
ON CONFLICT DO NOTHING;
