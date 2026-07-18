-- uploads of the same BOM content must remain immutable history records
-- (different bom UUIDs), so per-project hash must not be unique.
DROP INDEX IF EXISTS boms_project_hash_uidx;

