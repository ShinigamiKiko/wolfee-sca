<p align="center">
  <img src="frontend/public/logo.png" alt="Wolfee SCA" width="280">
</p>

# Wolfee SCA Platform

Three-service Docker Compose stack with PostgreSQL persistence.

| Service        | Port | Description                                      |
|----------------|------|--------------------------------------------------|
| `postgres`     | 5432 | PostgreSQL 16 — persistent storage               |
| `backend`      | 4000 | Go SCA scanner + REST API + background worker    |
| `frontend`     | 8085 | React + nginx                                    |

## Quick start

```bash
cp .env.example .env
# Edit .env — add GITHUB_TOKEN, NVD_API_KEY at minimum
docker compose up --build
```

Open http://localhost:8085

## Build speed

The first `docker compose up --build` creates `wolfee-vuln-data:local` and
downloads the offline OSV, NVD, PoC, malware, and Grype data. That is the one
long build. Later application rebuilds reuse that image and only compile the
Go server and React application.

Refresh the data explicitly when needed:

```bash
docker compose build backend-data
docker compose build backend frontend
```

## Authentication

First boot creates a default **admin / admin** account (forced password change
on first login). Set `WOLFEE_ADMIN_PASSWORD` to pick the initial password
instead.

- **UI sessions** — JWT via `POST /api/v1/auth/login`, stored in an HttpOnly
  cookie. Browser mutations also require the CSRF cookie/header pair. TTL is
  `WOLFEE_JWT_TTL` (default 8h). Bearer tokens remain accepted for API clients.
- **CI / automation** — team-scoped API keys (`wsca_...`) created in
  *Settings → API Keys*, sent as `X-Api-Key`. A key inherits its team's
  permissions; projects it creates are auto-attached to that team.
- **Permissions** (Dependency-Track style): `VIEW_PORTFOLIO`,
  `PORTFOLIO_MANAGEMENT`, `BOM_UPLOAD`, `VIEW_VULNERABILITY`,
  `VULNERABILITY_ANALYSIS`, `POLICY_MANAGEMENT`, `ACCESS_MANAGEMENT`,
  `SYSTEM_CONFIGURATION` — granted to users and teams; effective set is the
  union.
- **Portfolio ACL** — teams see only projects granted to them
  (*Settings → Teams → Project access*). Principals with `ACCESS_MANAGEMENT`
  bypass the ACL.
- **LDAP** — optional second identity provider (search+bind), configured via
  `WOLFEE_LDAP_*` env vars; users are auto-provisioned on first login with no
  permissions.
- **Deprecated**: the global `API_KEY` env var still works as a superuser key
  so existing CI keeps running — migrate to team API keys and remove it.

## API

### Projects
```
PUT    /api/v1/project           create project
GET    /api/v1/project           list all projects
GET    /api/v1/project/{uuid}    get one project
DELETE /api/v1/project/{uuid}    delete project

GET  /api/v1/project/{uuid}/branches   list branches
POST /api/v1/project/{uuid}/branches   create branch: {"name":"feature/api"}
```

Every project gets a default `main` branch. Branch creation is API-only; the
project page exposes a branch switcher but no create action.

### BOM Upload (async)
```
POST /api/v1/bom   multipart: project=<uuid>, bom=<file.json>
→ 200 { token, branchUuid }
```
Processing happens in the background worker. Poll `/api/v1/bom/token/{token}` for status.

Pass `branch=<name-or-uuid>` to upload into a branch. `upload=true` is the
CI-friendly alias for `autoCreate=true`: if a named project and/or branch does
not exist, the upload request creates it before queueing the SBOM.

```bash
curl -X POST http://localhost:4000/api/v1/bom \
  -H "X-Api-Key: $WOLFEE_API_KEY" \
  -F project=my-service \
  -F branch=feature/payment-refactor \
  -F upload=true \
  -F bom=@bom.json
```

JSON clients can send the equivalent payload with a base64-encoded BOM:

```json
{
  "projectName": "my-service",
  "branch": "feature/payment-refactor",
  "upload": true,
  "bom": "<base64 CycloneDX JSON>"
}
```

Branch-aware reads and rescans accept `?branch=<name-or-uuid>`. Without it,
the API uses the project's default branch, preserving existing integrations.

`WORKER_CONCURRENCY` controls how many BOM scans one backend processes in
parallel. The default is `3`; the backend enforces a hard maximum of `4`.

### Findings & Components (populated after BOM job completes)
```
GET /api/v1/finding/project/{uuid}?branch=<name-or-uuid>        findings for the branch's active BOM
GET /api/v1/vulnerability/project/{uuid}?branch=<name-or-uuid>  unique vulnerabilities for the branch
GET /api/v1/component/project/{uuid}?branch=<name-or-uuid>      components for the branch
GET /api/v1/metrics/project/{uuid}?branch=<name-or-uuid>        severity and audit counters for the branch
GET /api/v1/quality-gate/project/{uuid}?branch=<name-or-uuid>   pass/block result for the branch
```

The quality-gate response is evaluated from the active BOM of only the
requested branch. It includes the blocking findings so CI can explain a
failure without fetching the whole project:

```json
{
  "projectUuid": "...",
  "branch": { "uuid": "...", "name": "feature/payment-refactor" },
  "bomUuid": "...",
  "gate": "block",
  "pipeline": "failed",
  "findingsTotal": 12,
  "blockingFindings": 2,
  "critical": 1,
  "high": 4,
  "findings": [
    {
      "branchUuid": "...", "branchName": "feature/payment-refactor",
      "vulnerabilityId": "CVE-...", "severity": "CRITICAL", "cvss": 9.8,
      "componentName": "...", "componentVersion": "...",
      "gate": "block", "policyAction": "block", "policyWhy": "critical threshold exceeded"
    }
  ]
}
```

`findings` contains every finding from the branch's active BOM, ordered by severity (`CRITICAL` to `LOW`) and then by descending CVSS score.

Example CI gate (requires `jq`):

```bash
gate_json=$(curl -fsS --get \
  -H "X-Api-Key: $WOLFEE_API_KEY" \
  --data-urlencode "branch=$CI_COMMIT_REF_NAME" \
  "http://localhost:4000/api/v1/quality-gate/project/$WOLFEE_PROJECT_UUID")
echo "$gate_json" | jq .
test "$(echo "$gate_json" | jq -r .gate)" = "pass"
```

### Exports
```
GET /api/v1/finding/project/{uuid}/export?format=sarif          SARIF 2.1.0
GET /api/v1/finding/project/{uuid}/export?format=cyclonedx-vex  CycloneDX VEX
```

### Rules (global, persisted in DB)
```
GET /api/rules    current rules config
PUT /api/rules    replace rules config
```

### Legacy (frontend compatibility)
```
POST /api/scan         single-package scan with rules evaluation
```

## Architecture

```
cmd/server/main.go          entry point, DI wiring
internal/
  config/       env-based config
  domain/       entities: Project, BOM, Component, Finding, Job, Rules
  repository/   interfaces + memory.go + postgres.go + migrate.go
  service/      use cases (business logic)
  worker/       background job processor
  http/         thin HTTP handlers
  modules/      vulnerability data sources (OSV, NVD, EPSS, KEV…)
  scanner/      scan pipeline
migrations/     SQL migration files (auto-applied at startup)
```

## Storage modes

- **With DATABASE_URL**: PostgreSQL — data persists across restarts
- **Without DATABASE_URL**: in-memory — zero setup, data lost on restart

## Environment variables

See `.env.example` for all options.

## Production deployment

See [DEPLOY.md](DEPLOY.md) — TLS/ingress, secrets, rate limiting, BOM
retention, backup/restore, upgrades, and a production checklist.
# Build speed

The first `docker compose up --build` creates `wolfee-vuln-data:local`. It
downloads the offline vulnerability corpus and can take a long time. Later
application rebuilds reuse that image and only compile the Go server / React
application. Refresh the corpus explicitly with:

```bash
docker compose build backend-data
docker compose build backend frontend
```
