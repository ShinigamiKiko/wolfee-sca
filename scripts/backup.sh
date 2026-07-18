#!/usr/bin/env bash
# Wolfee SCA — PostgreSQL backup.
#
# Dumps the wolfee database from the running `postgres` compose service to a
# timestamped, gzip-compressed custom-format file. Custom format (pg_dump -Fc)
# is compressed and lets restore.sh do parallel, selective restores.
#
# Usage:
#   scripts/backup.sh [output_dir]
#
# Env (defaults match docker-compose.yml):
#   PG_SERVICE   compose service name          (default: postgres)
#   PG_USER      database user                 (default: wolfee)
#   PG_DB        database name                 (default: wolfee)
#   COMPOSE      docker compose command        (default: "docker compose")
#
# Restore with scripts/restore.sh <file>.
#
# Cron example (daily 02:30, keep 14 days):
#   30 2 * * *  cd /opt/wolfee && scripts/backup.sh /var/backups/wolfee \
#                 && find /var/backups/wolfee -name 'wolfee-*.dump.gz' -mtime +14 -delete
set -euo pipefail

OUT_DIR="${1:-./backups}"
PG_SERVICE="${PG_SERVICE:-postgres}"
PG_USER="${PG_USER:-wolfee}"
PG_DB="${PG_DB:-wolfee}"
COMPOSE="${COMPOSE:-docker compose}"

mkdir -p "$OUT_DIR"
STAMP="$(date -u +%Y%m%d-%H%M%S)"
OUT_FILE="$OUT_DIR/wolfee-$STAMP.dump.gz"

echo "[backup] dumping $PG_DB from service '$PG_SERVICE' → $OUT_FILE"
# -T: no TTY (works under cron). pg_dump streams to stdout; gzip on the host.
$COMPOSE exec -T "$PG_SERVICE" pg_dump -U "$PG_USER" -Fc "$PG_DB" | gzip > "$OUT_FILE"

SIZE="$(du -h "$OUT_FILE" | cut -f1)"
echo "[backup] done: $OUT_FILE ($SIZE)"
