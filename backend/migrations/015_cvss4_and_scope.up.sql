-- migrations/015_cvss4_and_scope.up.sql
-- Split CVSS v4.0 out of v3 fields (grype now emits both versions on the same
-- match) and add explicit Scope (S:U / S:C for v3, SC:*/SI:*/SA:* for v4)
-- parsed from the vector string so the UI can show it as a column/badge
-- without re-parsing on the frontend.

ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS vuln_cvss4       NUMERIC(4,1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS vuln_cvss4_vec   TEXT         NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS vuln_cvss3_scope TEXT         NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS vuln_cvss4_scope TEXT         NOT NULL DEFAULT '';
