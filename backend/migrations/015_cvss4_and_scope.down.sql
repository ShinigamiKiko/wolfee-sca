-- migrations/015_cvss4_and_scope.down.sql
ALTER TABLE findings
    DROP COLUMN IF EXISTS vuln_cvss4,
    DROP COLUMN IF EXISTS vuln_cvss4_vec,
    DROP COLUMN IF EXISTS vuln_cvss3_scope,
    DROP COLUMN IF EXISTS vuln_cvss4_scope;
