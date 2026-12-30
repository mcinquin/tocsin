#!/usr/bin/env bash
# Back up the tocsin PostgreSQL database of the docker compose stack.
#
#   scripts/backup.sh                 # writes backups/tocsin-YYYYmmddTHHMMSSZ.dump
#   BACKUP_DIR=/srv/backups BACKUP_RETENTION_DAYS=30 scripts/backup.sh
#
# The dump uses pg_dump's custom format (compressed, restorable with scripts/restore.sh or
# pg_restore). It is written to a temporary file, checked with `pg_restore --list`, then renamed:
# a failed run never leaves a truncated .dump behind. Dumps older than BACKUP_RETENTION_DAYS are
# deleted after a successful backup.
#
# Environment (all optional):
#   BACKUP_DIR              target directory (default: <repo>/backups)
#   BACKUP_RETENTION_DAYS   delete dumps older than this many days, 0 = keep all (default: 14)
#   DB_SERVICE              compose service of PostgreSQL (default: db)
#   POSTGRES_USER / POSTGRES_DB   (default: read from the running database container)
#   COMPOSE_FILE, COMPOSE_PROJECT_NAME   honoured by docker compose as usual
#
# Exit codes: 0 success, 1 usage or configuration error, 2 database service not running,
#             3 pg_dump failed, 4 dump verification failed.
set -euo pipefail

usage() {
  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi
if [[ $# -gt 0 ]]; then
  usage >&2
  exit 1
fi

cd "$(dirname "$0")/.."

BACKUP_DIR="${BACKUP_DIR:-$PWD/backups}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-14}"
DB_SERVICE="${DB_SERVICE:-db}"

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }

if ! [[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]]; then
  log "error: BACKUP_RETENTION_DAYS must be a non-negative integer (got '$RETENTION_DAYS')"
  exit 1
fi
if ! command -v docker >/dev/null 2>&1; then
  log "error: docker is not installed"
  exit 1
fi

if [[ -z "$(docker compose ps --status running --quiet "$DB_SERVICE" 2>/dev/null)" ]]; then
  log "error: compose service '$DB_SERVICE' is not running (docker compose up -d $DB_SERVICE)"
  exit 2
fi

# Same role and database as the running container (POSTGRES_USER / POSTGRES_DB in .env).
DB_USER="${POSTGRES_USER:-$(docker compose exec -T "$DB_SERVICE" printenv POSTGRES_USER)}"
DB_NAME="${POSTGRES_DB:-$(docker compose exec -T "$DB_SERVICE" printenv POSTGRES_DB)}"

umask 077
mkdir -p "$BACKUP_DIR"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
target="$BACKUP_DIR/tocsin-$timestamp.dump"
partial="$target.partial"
trap 'rm -f "$partial"' EXIT

log "dumping database '$DB_NAME' to $target"
if ! docker compose exec -T "$DB_SERVICE" pg_dump --username="$DB_USER" --dbname="$DB_NAME" --format=custom --compress=6 >"$partial"; then
  log "error: pg_dump failed"
  exit 3
fi

if ! docker compose exec -T "$DB_SERVICE" pg_restore --list <"$partial" >/dev/null; then
  log "error: the dump could not be read back by pg_restore"
  exit 4
fi

mv "$partial" "$target"
log "backup done ($(du -h "$target" | cut -f1))"

if [[ "$RETENTION_DAYS" -gt 0 ]]; then
  find "$BACKUP_DIR" -maxdepth 1 -type f -name 'tocsin-*.dump' -mtime +"$RETENTION_DAYS" -print -delete | while read -r removed; do
    log "removed old backup $removed"
  done
fi
