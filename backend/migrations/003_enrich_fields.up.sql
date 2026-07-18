-- migrations/003_enrich_fields.up.sql
-- Add missing enrichment fields to components and findings tables.

-- ── components: toxic + resolved version ──────────────────────
ALTER TABLE components
    ADD COLUMN IF NOT EXISTS resolved_version TEXT    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS is_toxic         BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS toxic_type       TEXT    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS toxic_desc       TEXT    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS toxic_commit     TEXT    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS is_deprecated    BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS licenses         TEXT[]  NOT NULL DEFAULT '{}';

-- ── findings: missing vuln fields ─────────────────────────────
ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS vuln_details    TEXT     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS vuln_published  TEXT     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS vuln_cvss2      NUMERIC(4,1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS vuln_cvss3_vec  TEXT     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS vuln_cvss2_vec  TEXT     NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS vuln_epss_pct   NUMERIC(8,6) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS vuln_poc_urls   JSONB    NOT NULL DEFAULT '[]',
    ADD COLUMN IF NOT EXISTS vuln_refs       TEXT[]   NOT NULL DEFAULT '{}';
