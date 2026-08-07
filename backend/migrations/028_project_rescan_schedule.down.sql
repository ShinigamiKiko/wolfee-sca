ALTER TABLE projects
    DROP CONSTRAINT IF EXISTS projects_rescan_interval_hours_check;

ALTER TABLE projects
    DROP COLUMN IF EXISTS rescan_interval_hours;
