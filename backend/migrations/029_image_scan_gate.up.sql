-- migrations/029_image_scan_gate.up.sql
-- Image scans now carry a quality gate verdict, evaluated against the project
-- rules at upload time. The per-vulnerability verdict lives inside the existing
-- vulnerabilities JSONB; these two columns are denormalized so list queries and
-- the branch gate can filter without unpacking every report.
ALTER TABLE image_scans
    ADD COLUMN IF NOT EXISTS gate TEXT NOT NULL DEFAULT 'pass';

ALTER TABLE image_scans
    ADD COLUMN IF NOT EXISTS blocking_vulns INT NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS image_scans_project_gate_idx
    ON image_scans (project_uuid, gate);
