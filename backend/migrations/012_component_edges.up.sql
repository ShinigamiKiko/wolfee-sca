-- component_edges: normalized dependency graph (parent -> child) per project+BOM.
-- Enables:
--   • "who depends on X?" queries without JSON scan
--   • multi-path chain computation via recursive CTE
--   • tagging edge source (sbom vs scanner) for conflict visibility
CREATE TABLE IF NOT EXISTS component_edges (
    project_uuid  TEXT NOT NULL REFERENCES projects(uuid) ON DELETE CASCADE,
    bom_uuid      TEXT NOT NULL REFERENCES boms(uuid)     ON DELETE CASCADE,
    parent_purl   TEXT NOT NULL,
    child_purl    TEXT NOT NULL,
    source        TEXT NOT NULL DEFAULT 'scanner',  -- 'sbom' | 'scanner'
    PRIMARY KEY (bom_uuid, parent_purl, child_purl)
);

-- Reverse lookup: "who depends on X?" — find all parents of a given pkg in a project.
CREATE INDEX IF NOT EXISTS idx_component_edges_child
    ON component_edges (project_uuid, child_purl);

-- Forward walk: "what does X pull in?" — find all children of a parent in a project.
CREATE INDEX IF NOT EXISTS idx_component_edges_parent
    ON component_edges (project_uuid, parent_purl);
