-- Allow queued BOM lifecycle status and enforce per-project hash uniqueness.

ALTER TABLE boms DROP CONSTRAINT IF EXISTS boms_status_check;
ALTER TABLE boms
    ADD CONSTRAINT boms_status_check
    CHECK (status IN ('PENDING','ACTIVE','SUPERSEDED','PARTIAL','FAILED'));

CREATE UNIQUE INDEX IF NOT EXISTS boms_project_hash_uidx
    ON boms(project_uuid, hash)
    WHERE hash <> '';
