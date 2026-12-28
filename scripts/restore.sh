#!/usr/bin/env bash
# Restore a tocsin database dump made by scripts/backup.sh into the docker compose stack.
#
#   scripts/restore.sh backups/tocsin-20260101T030000Z.dump
#   scripts/restore.sh --yes backups/tocsin-20260101T030000Z.dump   # no confirmation prompt
#
# Steps: check the dump, ask for confirmation, stop web and worker, drop and recreate the
# database, pg_restore, run the migrate service (brings an older dump up to the current schema),
# then start web and worker again. Everything in the current database is lost.
#
# Environment (all optional):
#   DB_SERVICE              compose service of PostgreSQL (default: db)
#   POSTGRES_USER / POSTGRES_DB   (default: read from the running database container)
#   COMPOSE_FILE, COMPOSE_PROJECT_NAME   honoured by docker compose as usual
#
# Exit codes: 0 success, 1 usage error or aborted, 2 database service not running,
#             3 invalid dump, 4 restore failed, 5 migration or restart failed.
set -euo pipefail

usage() {
  sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'
}

assume_yes=false
dump=""
for arg in "$@"; do
  case "$arg" in
    -h | --help)
      usage
      exit 0
      ;;
    -y | --yes) assume_yes=true ;;
    -*)
      usage >&2
      exit 1
      ;;
    *)
      if [[ -n "$dump" ]]; then
        usage >&2
        exit 1
      fi
      dump="$arg"
      ;;
  esac
done
if [[ -z "$dump" ]]; then
  usage >&2
  exit 1
fi
if [[ ! -f "$dump" || ! -r "$dump" ]]; then
  printf 'error: %s is not a readable file\n' "$dump" >&2
  exit 1
fi
# Resolve before changing directory.
dump="$(cd "$(dirname "$dump")" && pwd)/$(basename "$dump")"

cd "$(dirname "$0")/.."

DB_SERVICE="${DB_SERVICE:-db}"

log() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }

if [[ -z "$(docker compose ps --status running --quiet "$DB_SERVICE" 2>/dev/null)" ]]; then
  log "error: compose service '$DB_SERVICE' is not running (docker compose up -d $DB_SERVICE)"
  exit 2
fi

# Same role and database as the running container (POSTGRES_USER / POSTGRES_DB in .env).
DB_USER="${POSTGRES_USER:-$(docker compose exec -T "$DB_SERVICE" printenv POSTGRES_USER)}"
DB_NAME="${POSTGRES_DB:-$(docker compose exec -T "$DB_SERVICE" printenv POSTGRES_DB)}"

if ! docker compose exec -T "$DB_SERVICE" pg_restore --list <"$dump" >/dev/null; then
  log "error: $dump is not a valid pg_dump custom-format archive"
  exit 3
fi

if [[ "$assume_yes" != true ]]; then
  if [[ ! -t 0 ]]; then
    log "error: no terminal to confirm; pass --yes to restore non-interactively"
    exit 1
  fi
  printf 'This REPLACES the database "%s" with %s.\nAll current data is lost. Type "restore" to continue: ' "$DB_NAME" "$dump" >&2
  read -r answer
  if [[ "$answer" != "restore" ]]; then
    log "aborted"
    exit 1
  fi
fi

stage="stop"
on_exit() {
  local status=$?
  if [[ $status -ne 0 && "$stage" != "done" ]]; then
    log "restore failed during '$stage'. web and worker are left stopped; fix the problem and re-run, or restore another dump."
  fi
}
trap on_exit EXIT

log "stopping web and worker"
docker compose stop web worker

stage="recreate database"
log "recreating database '$DB_NAME'"
psql_admin() { docker compose exec -T "$DB_SERVICE" psql --username="$DB_USER" --dbname=postgres -v ON_ERROR_STOP=1 --quiet "$@"; }
psql_admin -c "DROP DATABASE IF EXISTS \"$DB_NAME\" WITH (FORCE)" || exit 4
psql_admin -c "CREATE DATABASE \"$DB_NAME\" OWNER \"$DB_USER\"" || exit 4

stage="pg_restore"
log "restoring $dump"
if ! docker compose exec -T "$DB_SERVICE" pg_restore --username="$DB_USER" --dbname="$DB_NAME" --no-owner --exit-on-error <"$dump"; then
  exit 4
fi

stage="migrate"
log "running migrations"
docker compose run --rm migrate || exit 5

stage="restart"
log "starting web and worker"
docker compose up -d web worker || exit 5

stage="done"
log "restore done"
