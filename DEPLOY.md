# Deploying Wolfee SCA

Production deployment guide for the self-hosted Wolfee SCA stack (a free,
self-hosted alternative to Dependency-Track).

## Topology

```
            ┌──────────────────────── host ────────────────────────┐
  clients → │  ingress / reverse proxy (TLS, CORS, XFF)             │
  (HTTPS)   │        │                    │                          │
            │        ▼                    ▼                          │
            │   frontend :8085       backend :4000                  │
            │   (React + nginx)  ──▶  (Go API + worker)             │
            │                              │                         │
            │                              ▼                         │
            │                        postgres :5432 (volume)        │
            └───────────────────────────────────────────────────────┘
```

TLS termination, HTTP→HTTPS redirect, and the CORS allow-list are handled by
**your ingress on the host** — the app speaks plain HTTP behind it. The backend
trusts `X-Forwarded-For` for client identification (rate limiting), so the
ingress must set it.

## Prerequisites

- Docker + Docker Compose v2
- A reverse proxy / ingress terminating TLS (nginx, Traefik, Caddy, k8s ingress)
- ~a few GB disk for the vulnerability-data image and Postgres volume

## 1. Configure

```bash
cp .env.example .env
```

Fill in `.env`. **Do not commit `.env`** — it holds secrets. Keep the file out
of version control (only `.env.example` is tracked) and supply it from your
host / secret manager.

Minimum for production:

| Variable | Purpose |
|----------|---------|
| `DATABASE_URL` | Postgres DSN. Required — the server refuses to start without it (unless `WOLFEE_ALLOW_MEMORY_STORE=true`, dev only). |
| `WOLFEE_ADMIN_PASSWORD` | Initial admin password. If empty, first boot creates `admin/admin` with a forced password change. |
| `WOLFEE_JWT_SECRET` | JWT signing key. If empty, one is generated and persisted in `system_secrets` (sessions survive restarts either way). Set it explicitly to share across replicas. |
| `POSTGRES_PASSWORD` | Change from the default `wolfee` in `docker-compose.yml` for any real deployment. |

Optional but recommended:

| Variable | Default | Purpose |
|----------|---------|---------|
| `NVD_API_KEY`, `GITHUB_TOKEN` | — | Higher upstream rate limits for enrichment. |
| `WOLFEE_BOM_RETENTION_COUNT` | `20` | BOM snapshots kept per project. |
| `WOLFEE_RATELIMIT_ENABLED` | `true` | Master switch for per-IP rate limiting. |
| `WOLFEE_LOGIN_RATE_PER_MIN` | `20` | Login attempts/min per IP (brute-force guard). |
| `WOLFEE_BOM_RATE_PER_MIN` | `120` | BOM uploads/min per IP. |
| `WOLFEE_TRUST_PROXY` | `false` | Use `X-Forwarded-For` as client IP; set `true` only behind a trusted ingress. |
| `WOLFEE_CORS_ORIGINS` | — | Comma-separated allowed browser origins; leave empty for same-origin frontend. |
| `WOLFEE_COOKIE_SECURE` | auto | Force `Secure` on auth/CSRF cookies when HTTPS is terminated upstream. |

Deprecated: the global `API_KEY` superuser key. Leave it **empty** and create
team-scoped API keys in *Settings → API Keys* instead.

## 2. Launch

```bash
docker compose up --build -d
```

First boot warms the local vulnerability indexes (KEV/EPSS/OSV/NVD/malware);
the backend reports healthy at `/health/ready` only once warm — expect a couple
of minutes on a cold image. Migrations run automatically at startup.

## 3. Reverse proxy / TLS

The stack listens on host ports `8085` (frontend) and localhost-only `4000`
(backend). Front it with your ingress. Minimal nginx example:

```nginx
server {
    listen 443 ssl http2;
    server_name wolfee.example.com;

    ssl_certificate     /etc/ssl/wolfee/fullchain.pem;
    ssl_certificate_key /etc/ssl/wolfee/privkey.pem;

    # SBOM uploads are multi-MB; raise above nginx's 1 MB default (and the
    # backend's 20 MB BOM cap) or uploads 413 at the ingress.
    client_max_body_size 25m;

    # Frontend (nginx already proxies /api → backend inside the compose net,
    # so a single upstream to :8085 is enough for the bundled stack).
    location / {
        proxy_pass http://127.0.0.1:8085;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;  # required
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

server {                       # HTTP → HTTPS redirect
    listen 80;
    server_name wolfee.example.com;
    return 301 https://$host$request_uri;
}
```

CORS is disabled by default for same-origin frontend/API traffic. If the API is
exposed on a separate origin, set `WOLFEE_CORS_ORIGINS` to an explicit
comma-separated allow-list.

## 4. Backups

`scripts/backup.sh` dumps Postgres (compressed custom format) via the running
compose service; `scripts/restore.sh` restores one.

```bash
# one-off
scripts/backup.sh /var/backups/wolfee

# nightly cron (02:30), keep 14 days
30 2 * * *  cd /opt/wolfee && scripts/backup.sh /var/backups/wolfee \
              && find /var/backups/wolfee -name 'wolfee-*.dump.gz' -mtime +14 -delete
```

Restore (destructive — stop the backend first):

```bash
docker compose stop backend
scripts/restore.sh /var/backups/wolfee/wolfee-YYYYMMDD-HHMMSS.dump.gz
docker compose start backend
```

Also back up the `.env` file (secrets) out-of-band. The Postgres data lives in
the `postgres_data` Docker volume.

## 5. Upgrades

```bash
git pull
docker compose up --build -d
```

Migrations under `backend/migrations/` are applied automatically at startup and
are additive/idempotent. Take a backup before upgrading. Roll back a bad deploy
by checking out the previous tag and restoring the pre-upgrade dump.

## 6. Health & observability

| Endpoint | Use |
|----------|-----|
| `GET /health/live` | Liveness — process is up (ignores warmup). |
| `GET /health/ready` | Readiness — vuln indexes warmed + DB reachable. Gate traffic on this. |
| `GET /metrics` | Prometheus exposition. Requires `SYSTEM_CONFIGURATION` auth. |

## 7. Notifications (chat webhook)

Wolfee posts a per-scan report to a channel via an incoming webhook. Every
free platform works — Mattermost, Slack, Rocket.Chat (identical payload) and
Discord.

1. Create an **incoming webhook** in your platform (Mattermost: *Integrations →
   Incoming Webhooks*; Slack/Discord: channel/app settings) and copy the URL.
2. Set in `.env`:

```bash
WOLFEE_WEBHOOK_URL=https://mattermost.example.com/hooks/xxxxxxxx
WOLFEE_WEBHOOK_KIND=mattermost          # mattermost | slack | rocketchat | discord
WOLFEE_WEBHOOK_ONLY_ACTIONABLE=true     # skip "all clear" scans
WOLFEE_WEBHOOK_BASE_URL=https://wolfee.example.com   # links the project in the message
```

Each completed scan posts severity counts (critical/high/medium/low),
new/fixed deltas, the policy-gate result, and a link to the project. Delivery
is best-effort and runs in the background — a slow or down webhook never blocks
or fails a scan.

## 8. CI integration & exports

Authenticate CI with a team API key (`wsca_…`) via the `X-Api-Key` header.

- Upload an SBOM: `POST /api/v1/bom` (multipart `project`, `bom`).
- Export findings for a project:
  - SARIF (CI annotations): `GET /api/v1/finding/project/{uuid}/export?format=sarif`
  - CycloneDX VEX (share triage decisions): `GET /api/v1/finding/project/{uuid}/export?format=cyclonedx-vex`

## Production checklist

- [ ] `DATABASE_URL` set; `WOLFEE_ALLOW_MEMORY_STORE` unset
- [ ] `POSTGRES_PASSWORD` changed from default
- [ ] `WOLFEE_ADMIN_PASSWORD` set (or admin password changed on first login)
- [ ] `.env` kept out of git; secrets sourced from host/secret manager
- [ ] Global `API_KEY` empty; CI uses team API keys
- [ ] TLS terminated at ingress; HTTP redirects to HTTPS; `X-Forwarded-For` set
- [ ] Rate limiting enabled (`WOLFEE_RATELIMIT_ENABLED=true`)
- [ ] Nightly backups scheduled and a restore tested
- [ ] `/metrics` reachable only by the scrape job
- [ ] Traffic gated on `/health/ready`
