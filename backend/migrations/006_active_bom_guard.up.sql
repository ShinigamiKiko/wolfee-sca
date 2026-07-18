-- migrations/006_active_bom_guard.up.sql
-- Hard guard: only one ACTIVE BOM is allowed per project.
CREATE UNIQUE INDEX IF NOT EXISTS boms_one_active_per_project_uidx
    ON boms(project_uuid)
    WHERE status = 'ACTIVE';
