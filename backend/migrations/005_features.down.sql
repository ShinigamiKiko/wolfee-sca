-- migrations/005_features.down.sql
DROP TABLE IF EXISTS analysis_audit;
ALTER TABLE findings
    DROP COLUMN IF EXISTS bom_uuid,
    DROP COLUMN IF EXISTS component_purl,
    DROP COLUMN IF EXISTS component_relation,
    DROP COLUMN IF EXISTS delta,
    DROP COLUMN IF EXISTS analysis_comment,
    DROP COLUMN IF EXISTS analysis_by,
    DROP COLUMN IF EXISTS analysis_at,
    DROP COLUMN IF EXISTS vuln_fixed_version,
    DROP COLUMN IF EXISTS vuln_fix_available;
ALTER TABLE components
    DROP COLUMN IF EXISTS bom_ref,
    DROP COLUMN IF EXISTS fixed_version,
    DROP COLUMN IF EXISTS fix_available;
ALTER TABLE boms
    DROP COLUMN IF EXISTS status,
    DROP COLUMN IF EXISTS summary;
