-- rollback: restore strict uniqueness on (project_uuid, hash)
CREATE UNIQUE INDEX IF NOT EXISTS boms_project_hash_uidx
    ON boms(project_uuid, hash)
    WHERE hash <> '';

