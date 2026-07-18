-- migrations/001_initial.up.sql
-- Full initial schema for Wolfee SCA platform.

-- ── Extensions ────────────────────────────────────────────────
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ── Projects ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS projects (
    uuid        TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
    slug        TEXT NOT NULL DEFAULT '',
    name        TEXT NOT NULL,
    version     TEXT NOT NULL DEFAULT '',
    classifier  TEXT NOT NULL DEFAULT 'APPLICATION',
    description TEXT NOT NULL DEFAULT '',
    active      BOOLEAN NOT NULL DEFAULT true,
    is_latest   BOOLEAN NOT NULL DEFAULT true,
    parent_uuid TEXT REFERENCES projects(uuid) ON DELETE SET NULL,
    tags        TEXT[] NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS projects_name_version_uidx
    ON projects(lower(name), lower(version));

CREATE UNIQUE INDEX IF NOT EXISTS projects_slug_uidx
    ON projects(slug)
    WHERE slug <> '';

-- ── BOMs ──────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS boms (
    uuid         TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
    project_uuid TEXT NOT NULL REFERENCES projects(uuid) ON DELETE CASCADE,
    format       TEXT NOT NULL DEFAULT 'CycloneDX',
    raw          BYTEA NOT NULL,
    uploaded_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS boms_project_uuid_idx ON boms(project_uuid);

-- ── Components ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS components (
    uuid         TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
    project_uuid TEXT NOT NULL REFERENCES projects(uuid) ON DELETE CASCADE,
    bom_uuid     TEXT NOT NULL REFERENCES boms(uuid) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    version      TEXT NOT NULL DEFAULT '',
    purl         TEXT NOT NULL DEFAULT '',
    system       TEXT NOT NULL DEFAULT '',
    relation     TEXT NOT NULL DEFAULT 'transitive'
);

CREATE INDEX IF NOT EXISTS components_project_uuid_idx ON components(project_uuid);
CREATE INDEX IF NOT EXISTS components_bom_uuid_idx     ON components(bom_uuid);

-- ── Findings ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS findings (
    uuid               TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
    project_uuid       TEXT NOT NULL REFERENCES projects(uuid) ON DELETE CASCADE,
    component_uuid     TEXT NOT NULL REFERENCES components(uuid) ON DELETE CASCADE,
    component_name     TEXT NOT NULL,
    component_version  TEXT NOT NULL DEFAULT '',

    -- Vulnerability fields (denormalized for query speed)
    vuln_id            TEXT NOT NULL,
    vuln_cve           TEXT NOT NULL DEFAULT '',
    vuln_ghsa          TEXT NOT NULL DEFAULT '',
    vuln_summary       TEXT NOT NULL DEFAULT '',
    vuln_severity      TEXT NOT NULL DEFAULT 'UNKNOWN',
    vuln_cvss3         NUMERIC(4,1) NOT NULL DEFAULT 0,
    vuln_epss          NUMERIC(8,6) NOT NULL DEFAULT 0,
    vuln_in_kev        BOOLEAN NOT NULL DEFAULT false,
    vuln_has_poc       BOOLEAN NOT NULL DEFAULT false,
    vuln_fix           TEXT NOT NULL DEFAULT '',
    vuln_aliases       TEXT[] NOT NULL DEFAULT '{}',

    -- Policy/gate fields
    suppressed         BOOLEAN NOT NULL DEFAULT false,
    analysis_state     TEXT NOT NULL DEFAULT 'NOT_SET',
    gate               TEXT NOT NULL DEFAULT 'pass',   -- pass | block
    policy_action      TEXT NOT NULL DEFAULT 'allow',  -- allow | warn | block | ignore
    policy_why         TEXT NOT NULL DEFAULT '',

    found_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS findings_project_uuid_idx   ON findings(project_uuid);
CREATE INDEX IF NOT EXISTS findings_component_uuid_idx ON findings(component_uuid);
CREATE INDEX IF NOT EXISTS findings_vuln_id_idx        ON findings(vuln_id);
CREATE INDEX IF NOT EXISTS findings_severity_idx       ON findings(vuln_severity);
CREATE INDEX IF NOT EXISTS findings_gate_idx           ON findings(gate);

-- ── Jobs ──────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS jobs (
    uuid         TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
    project_uuid TEXT NOT NULL REFERENCES projects(uuid) ON DELETE CASCADE,
    bom_uuid     TEXT NOT NULL REFERENCES boms(uuid) ON DELETE CASCADE,
    status       TEXT NOT NULL DEFAULT 'PENDING',  -- PENDING | PROCESSING | DONE | FAILED
    error        TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS jobs_status_idx       ON jobs(status);
CREATE INDEX IF NOT EXISTS jobs_project_uuid_idx ON jobs(project_uuid);
-- Worker claims next PENDING job ordered by creation time
CREATE INDEX IF NOT EXISTS jobs_pending_idx      ON jobs(created_at) WHERE status = 'PENDING';

-- ── Rules config ──────────────────────────────────────────────
-- Single-row table. Use ON CONFLICT to upsert.
CREATE TABLE IF NOT EXISTS rules_config (
    id         INTEGER PRIMARY KEY DEFAULT 1,
    config     JSONB NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT single_row CHECK (id = 1)
);

-- Seed with safe defaults on first run
INSERT INTO rules_config (id, config) VALUES (1, '{
  "policies": [],
  "ignores": [],
  "thresholds": {
    "crit": 0,
    "high": 3,
    "med": 10,
    "epss": 7,
    "kev": true,
    "toxic": true,
    "poc": true
  }
}') ON CONFLICT (id) DO NOTHING;
