DROP TABLE IF EXISTS project_team_permissions;
DROP INDEX IF EXISTS project_branches_cleanup_idx;
ALTER TABLE project_branches DROP COLUMN IF EXISTS last_activity_at;
ALTER TABLE projects DROP CONSTRAINT IF EXISTS projects_branch_retention_days_chk;
ALTER TABLE projects DROP COLUMN IF EXISTS branch_retention_days;
