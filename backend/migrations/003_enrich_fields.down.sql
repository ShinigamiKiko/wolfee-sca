-- migrations/003_enrich_fields.down.sql
ALTER TABLE components
    DROP COLUMN IF EXISTS resolved_version,
    DROP COLUMN IF EXISTS is_toxic,
    DROP COLUMN IF EXISTS toxic_type,
    DROP COLUMN IF EXISTS toxic_desc,
    DROP COLUMN IF EXISTS toxic_commit,
    DROP COLUMN IF EXISTS is_deprecated,
    DROP COLUMN IF EXISTS licenses;

ALTER TABLE findings
    DROP COLUMN IF EXISTS vuln_details,
    DROP COLUMN IF EXISTS vuln_published,
    DROP COLUMN IF EXISTS vuln_cvss2,
    DROP COLUMN IF EXISTS vuln_cvss3_vec,
    DROP COLUMN IF EXISTS vuln_cvss2_vec,
    DROP COLUMN IF EXISTS vuln_epss_pct,
    DROP COLUMN IF EXISTS vuln_poc_urls,
    DROP COLUMN IF EXISTS vuln_refs;
