#!/usr/bin/env bash
# Wolfee SCA — PostgreSQL restore.
#
# Restores a backup produced by scripts/backup.sh (gzip'd pg_dump custom
# format) into the running `postgres` compose service.
#
# Usage:
#   scripts/restore.sh <backup-file.dump.gz>
#
# Env (defaults match docker-compose.yml):
#   PG_SERVICE   compose service name   (default: postgres)
#   PG_USER      database user          (default: wolfee)
#   PG_DB        database name          (default: wolfee)
#   COMPOSE      docker compose command (default: "docker compose")
#
# WARNING: this is destructive. --clean --if-exists drops existing objects
# before recreating them. Stop the backend first so it isn't writing during
# the restore:
#   docker compose stop backend
#   scripts/restore.sh backups/wolfee-YYYYMMDD-HHMMSS.dump.gz
#   docker compose start backend
set -euo pipefail

FILE="${1:-}"
if [[ -z "$FILE" ]]; then
  echo "usage: $0 <backup-file.dump.gz>" >&2
  exit 1
fi
if [[ ! -f "$FILE" ]]; then
  echo "[restore] file not found: $FILE" >&2
  exit 1
fi

PG_SERVICE="${PG_SERVICE:-postgres}"
PG_USER="${PG_USER:-wolfee}"
PG_DB="${PG_DB:-wolfee}"
COMPOSE="${COMPOSE:-docker compose}"

echo "[restore] restoring $FILE → $PG_DB (service '$PG_SERVICE')"
echo "[restore] this DROPS and recreates existing objects. Ctrl-C within 5s to abort."
sleep 5

# gunzip on the host, stream into pg_restore inside the container.
# --clean --if-exists: replace existing schema. --no-owner: portable across
# role names. Exit status of pg_restore is honored (pipefail).
gunzip -c "$FILE" | $COMPOSE exec -T "$PG_SERVICE" \
  pg_restore -U "$PG_USER" -d "$PG_DB" --clean --if-exists --no-owner

echo "[restore] done. Start the backend: $COMPOSE start backend"
