-- 023_auth: users, teams, permissions, API keys, portfolio ACL.
-- The default admin user is NOT seeded here — bcrypt hashes must be generated
-- at runtime, so bootstrap lives in Go (internal/auth/bootstrap.go).

CREATE TABLE IF NOT EXISTS users (
    id                    BIGSERIAL PRIMARY KEY,
    username              TEXT NOT NULL,
    password_hash         TEXT,                          -- bcrypt; NULL for LDAP accounts
    type                  TEXT NOT NULL DEFAULT 'MANAGED'
                          CHECK (type IN ('MANAGED','LDAP')),
    email                 TEXT NOT NULL DEFAULT '',
    fullname              TEXT NOT NULL DEFAULT '',
    force_password_change BOOLEAN NOT NULL DEFAULT false,
    active                BOOLEAN NOT NULL DEFAULT true,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login            TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS users_username_uidx ON users(lower(username));

CREATE TABLE IF NOT EXISTS teams (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    builtin    BOOLEAN NOT NULL DEFAULT false,   -- Administrators: not deletable
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS teams_name_uidx ON teams(lower(name));

CREATE TABLE IF NOT EXISTS team_members (
    team_id BIGINT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (team_id, user_id)
);
CREATE INDEX IF NOT EXISTS team_members_user_idx ON team_members(user_id);

CREATE TABLE IF NOT EXISTS permissions (
    name        TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT ''
);
INSERT INTO permissions (name, description) VALUES
 ('VIEW_PORTFOLIO','Read projects, BOMs, components, metrics'),
 ('PORTFOLIO_MANAGEMENT','Create/update/delete projects and BOMs'),
 ('BOM_UPLOAD','Upload SBOMs and image scans, trigger rescans'),
 ('VIEW_VULNERABILITY','Read findings and vulnerabilities'),
 ('VULNERABILITY_ANALYSIS','Triage findings, set analysis state'),
 ('POLICY_MANAGEMENT','Edit global and per-project rules'),
 ('ACCESS_MANAGEMENT','Manage users, teams, API keys, ACLs (bypasses portfolio ACL)'),
 ('SYSTEM_CONFIGURATION','Manage system-level configuration')
ON CONFLICT (name) DO NOTHING;

CREATE TABLE IF NOT EXISTS user_permissions (
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    permission TEXT   NOT NULL REFERENCES permissions(name) ON DELETE CASCADE,
    PRIMARY KEY (user_id, permission)
);

CREATE TABLE IF NOT EXISTS team_permissions (
    team_id    BIGINT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    permission TEXT   NOT NULL REFERENCES permissions(name) ON DELETE CASCADE,
    PRIMARY KEY (team_id, permission)
);

CREATE TABLE IF NOT EXISTS api_keys (
    id         BIGSERIAL PRIMARY KEY,
    team_id    BIGINT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    key_hash   TEXT NOT NULL,               -- hex(sha256(full key)); raw key never stored
    prefix     TEXT NOT NULL,               -- "wsca_" + first chars, display only
    comment    TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used  TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS api_keys_hash_uidx ON api_keys(key_hash);
CREATE INDEX IF NOT EXISTS api_keys_team_idx ON api_keys(team_id);

CREATE TABLE IF NOT EXISTS project_access (
    project_uuid TEXT   NOT NULL REFERENCES projects(uuid) ON DELETE CASCADE,
    team_id      BIGINT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    PRIMARY KEY (project_uuid, team_id)
);
CREATE INDEX IF NOT EXISTS project_access_team_idx ON project_access(team_id);

-- key/value secrets (JWT signing key persisted here when env is unset)
CREATE TABLE IF NOT EXISTS system_secrets (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Seed built-in Administrators team with every permission (no secret material in SQL)
INSERT INTO teams (name, builtin) VALUES ('Administrators', true)
ON CONFLICT DO NOTHING;
INSERT INTO team_permissions (team_id, permission)
  SELECT t.id, p.name FROM teams t CROSS JOIN permissions p
  WHERE lower(t.name) = 'administrators'
ON CONFLICT DO NOTHING;
