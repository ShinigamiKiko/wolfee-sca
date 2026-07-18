CREATE TABLE IF NOT EXISTS project_rules_config (
    project_uuid TEXT        NOT NULL REFERENCES projects(uuid) ON DELETE CASCADE,
    config       JSONB       NOT NULL DEFAULT '{}',
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (project_uuid)
);
