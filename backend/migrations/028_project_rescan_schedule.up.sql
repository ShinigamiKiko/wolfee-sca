ALTER TABLE projects
    ADD COLUMN IF NOT EXISTS rescan_interval_hours INTEGER;

ALTER TABLE projects
    ADD CONSTRAINT projects_rescan_interval_hours_check
    CHECK (rescan_interval_hours IS NULL OR rescan_interval_hours IN (5, 12, 24, 120, 360, 720));
