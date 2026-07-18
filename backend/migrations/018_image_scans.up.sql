-- migrations/018_image_scans.up.sql
-- Container image scan reports uploaded per project. Reports come pre-parsed
-- from the frontend (Trivy / Grype / generic JSON normalized to a single
-- shape) and are stored as JSONB so the table works for any scanner without
-- schema churn. Counts by severity are denormalized for cheap list queries.

-- projects.uuid is TEXT (see 001_initial.up.sql), so the FK column must
-- match. Earlier this was declared UUID and Postgres rejected the FK with
-- "foreign key constraint cannot be implemented" (SQLSTATE 42804), which
-- crash-looped the backend on startup.
CREATE TABLE IF NOT EXISTS image_scans (
    uuid          TEXT PRIMARY KEY,
    project_uuid  TEXT NOT NULL REFERENCES projects(uuid) ON DELETE CASCADE,
    image         TEXT NOT NULL DEFAULT '',
    scanner       TEXT NOT NULL DEFAULT '',
    scanned_at    TIMESTAMPTZ,
    uploaded_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sev_critical  INT NOT NULL DEFAULT 0,
    sev_high      INT NOT NULL DEFAULT 0,
    sev_medium    INT NOT NULL DEFAULT 0,
    sev_low       INT NOT NULL DEFAULT 0,
    sev_unknown   INT NOT NULL DEFAULT 0,
    sev_total     INT NOT NULL DEFAULT 0,
    vulnerabilities JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE INDEX IF NOT EXISTS image_scans_project_uploaded_idx
    ON image_scans (project_uuid, uploaded_at DESC);
