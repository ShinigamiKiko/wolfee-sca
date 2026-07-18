-- vuln_cache: persistent cache for external API responses (NVD, EPSS, OSV, GHSA, deps.dev).
-- Survives restarts and avoids re-fetching known-stable data.
-- Writes are upserts so fresh fetches overlay onto existing index.
CREATE TABLE IF NOT EXISTS vuln_cache (
    source      TEXT        NOT NULL,  -- 'nvd' | 'epss' | 'osv' | 'ghsa' | 'depsdev' | 'vulndb' | 'sonatype'
    key         TEXT        NOT NULL,  -- cve id, pkg purl, etc
    value       JSONB       NOT NULL,
    fetched_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (source, key)
);

-- Pruning expired entries
CREATE INDEX IF NOT EXISTS idx_vuln_cache_expires ON vuln_cache (expires_at);
