DROP INDEX IF EXISTS image_scans_project_gate_idx;
ALTER TABLE image_scans DROP COLUMN IF EXISTS blocking_vulns;
ALTER TABLE image_scans DROP COLUMN IF EXISTS gate;
