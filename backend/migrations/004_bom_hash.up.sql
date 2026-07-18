-- migrations/004_bom_hash.up.sql
-- Add SHA-256 hash column to boms for deduplication.
ALTER TABLE boms ADD COLUMN IF NOT EXISTS hash TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS boms_hash_idx ON boms(project_uuid, hash) WHERE hash <> '';
