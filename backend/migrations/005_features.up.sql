-- migrations/005_features.up.sql
-- Active BOM tracking, import summary, finding delta, analysis workflow, remediation.

-- ── Fix 1: BOM status (active / superseded) ───────────────────
ALTER TABLE boms
    ADD COLUMN IF NOT EXISTS status     TEXT NOT NULL DEFAULT 'ACTIVE',
    ADD COLUMN IF NOT EXISTS summary    JSONB;

CREATE INDEX IF NOT EXISTS boms_status_idx ON boms(project_uuid, status);

-- ── Fix 9: Job stores import summary ──────────────────────────
-- (summary is stored on BOM; job just references it via bom_uuid)

-- ── Fix 3 + 6: findings enhancements ─────────────────────────
ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS bom_uuid           TEXT    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS component_purl     TEXT    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS component_relation TEXT    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS delta              TEXT    NOT NULL DEFAULT '',   -- NEW|FIXED|UNCHANGED
    -- Fix 6: analysis workflow
    ADD COLUMN IF NOT EXISTS analysis_comment   TEXT    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS analysis_by        TEXT    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS analysis_at        TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS findings_bom_uuid_idx ON findings(bom_uuid);
CREATE INDEX IF NOT EXISTS findings_delta_idx    ON findings(project_uuid, delta) WHERE delta <> '';

-- ── Fix 6: analysis audit log ─────────────────────────────────
CREATE TABLE IF NOT EXISTS analysis_audit (
    uuid         TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
    finding_uuid TEXT NOT NULL REFERENCES findings(uuid) ON DELETE CASCADE,
    project_uuid TEXT NOT NULL REFERENCES projects(uuid) ON DELETE CASCADE,
    old_state    TEXT NOT NULL DEFAULT '',
    new_state    TEXT NOT NULL DEFAULT '',
    comment      TEXT NOT NULL DEFAULT '',
    author       TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS audit_finding_idx ON analysis_audit(finding_uuid);
CREATE INDEX IF NOT EXISTS audit_project_idx ON analysis_audit(project_uuid);

-- ── Fix 5: purl-based component identity ─────────────────────
ALTER TABLE components
    ADD COLUMN IF NOT EXISTS bom_ref        TEXT NOT NULL DEFAULT '',
    -- Fix 10: remediation info
    ADD COLUMN IF NOT EXISTS fixed_version  TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS fix_available  BOOLEAN NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS components_purl_idx ON components(project_uuid, purl) WHERE purl <> '';

-- ── Fix 10: vulnerability fix info in findings ────────────────
ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS vuln_fixed_version TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS vuln_fix_available BOOLEAN NOT NULL DEFAULT false;
