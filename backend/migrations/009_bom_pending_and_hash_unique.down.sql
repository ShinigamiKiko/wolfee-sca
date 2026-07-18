DROP INDEX IF EXISTS boms_project_hash_uidx;

ALTER TABLE boms DROP CONSTRAINT IF EXISTS boms_status_check;
ALTER TABLE boms
    ADD CONSTRAINT boms_status_check
    CHECK (status IN ('ACTIVE','SUPERSEDED','PARTIAL','FAILED'));
