-- migrations/004_bom_hash.down.sql
DROP INDEX IF EXISTS boms_hash_idx;
ALTER TABLE boms DROP COLUMN IF EXISTS hash;
