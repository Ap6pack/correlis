#!/bin/sh
# Restore a backup made by deploy/backup.sh into a stack whose API and worker are stopped.
#
#   docker compose -f deploy/compose.production.yaml --env-file deploy/production.env stop api worker caddy
#   deploy/restore.sh deploy/backups/<timestamp>
#   docker compose -f deploy/compose.production.yaml --env-file deploy/production.env up -d
#
# This replaces the whole database and adds the backed-up evidence files. The dump is loaded
# into a separate database that takes the live one's place only once it has loaded completely,
# so a failed restore changes no records, and nothing added by a newer release is left behind.
# That needs free disk space for a second copy of the database while it runs.
#
# The same deploy/secrets (above all credential_pepper) must be in place, or no restored token
# or session will verify.
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
compose="docker compose -f $here/compose.production.yaml --env-file ${CORRELIS_ENV_FILE:-$here/production.env}"
in="${1:?usage: deploy/restore.sh <backup-dir>}"

(cd "$in" && sha256sum -c SHA256SUMS)
$compose up -d postgres
until $compose exec -T postgres pg_isready -U correlis -d correlis >/dev/null 2>&1; do sleep 1; done

sql() { $compose exec -T postgres psql -U correlis -d postgres -v ON_ERROR_STOP=1 -qAt "$@"; }

connected="$(sql -c "SELECT count(*) FROM pg_stat_activity WHERE datname = 'correlis' AND application_name <> 'pg_isready'")"
if [ "$connected" -ne 0 ]; then
    echo "the database is in use; stop the stack first: $compose stop api worker caddy" >&2
    exit 1
fi

$compose run --rm --no-deps -T --entrypoint tar api -C /var/lib/correlis/evidence -xf - \
    < "$in/evidence.tar"

sql -c "SET client_min_messages = warning" -c "DROP DATABASE IF EXISTS correlis_restore" -c "CREATE DATABASE correlis_restore"
$compose exec -T postgres pg_restore -U correlis -d correlis_restore --no-owner --exit-on-error \
    < "$in/database.dump"
sql <<'SQL'
BEGIN;
ALTER DATABASE correlis RENAME TO correlis_replaced;
ALTER DATABASE correlis_restore RENAME TO correlis;
COMMIT;
DROP DATABASE correlis_replaced;
SQL
echo "restored from $in; start the stack with: $compose up -d"
