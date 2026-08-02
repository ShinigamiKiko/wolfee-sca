-- Keep denormalized project ownership consistent with the BOM that owns rows.
ALTER TABLE boms
    ADD CONSTRAINT boms_project_uuid_uuid_key UNIQUE (project_uuid, uuid);

ALTER TABLE components
    ADD CONSTRAINT components_bom_project_fk
    FOREIGN KEY (project_uuid, bom_uuid)
    REFERENCES boms (project_uuid, uuid)
    ON DELETE CASCADE;

ALTER TABLE findings
    ADD CONSTRAINT findings_bom_project_fk
    FOREIGN KEY (project_uuid, bom_uuid)
    REFERENCES boms (project_uuid, uuid)
    ON DELETE CASCADE;

ALTER TABLE components
    ADD CONSTRAINT components_project_uuid_uuid_key UNIQUE (project_uuid, uuid);

ALTER TABLE findings
    ADD CONSTRAINT findings_component_project_fk
    FOREIGN KEY (project_uuid, component_uuid)
    REFERENCES components (project_uuid, uuid)
    ON DELETE CASCADE;

ALTER TABLE jobs
    ADD CONSTRAINT jobs_bom_project_fk
    FOREIGN KEY (project_uuid, bom_uuid)
    REFERENCES boms (project_uuid, uuid)
    ON DELETE CASCADE;

ALTER TABLE component_edges
    ADD CONSTRAINT component_edges_bom_project_fk
    FOREIGN KEY (project_uuid, bom_uuid)
    REFERENCES boms (project_uuid, uuid)
    ON DELETE CASCADE;
