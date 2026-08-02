ALTER TABLE component_edges DROP CONSTRAINT IF EXISTS component_edges_bom_project_fk;
ALTER TABLE jobs DROP CONSTRAINT IF EXISTS jobs_bom_project_fk;
ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_component_project_fk;
ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_bom_project_fk;
ALTER TABLE components DROP CONSTRAINT IF EXISTS components_project_uuid_uuid_key;
ALTER TABLE components DROP CONSTRAINT IF EXISTS components_bom_project_fk;
ALTER TABLE boms DROP CONSTRAINT IF EXISTS boms_project_uuid_uuid_key;
