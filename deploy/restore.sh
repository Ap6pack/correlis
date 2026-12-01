#!/bin/sh
# Restore a backup made by deploy/backup.sh into a stack whose API and worker are stopped.
#
#   docker compose -f deploy/compose.production.yaml --env-file deploy/production.env stop api worker caddy
#   deploy/restore.sh deploy/backups/<timestamp>
#   docker compose -f deploy/compose.production.yaml --env-file deploy/production.env up -d
#
# This replaces the database contents and adds the backed-up evidence files. The same
# deploy/secrets (above all credential_pepper) must be in place, or no restored token or
# session will verify.
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
compose="docker compose -f $here/compose.production.yaml --env-file ${CORRELIS_ENV_FILE:-$here/production.env}"
in="${1:?usage: deploy/restore.sh <backup-dir>}"

(cd "$in" && sha256sum -c SHA256SUMS)
$compose up -d postgres
until $compose exec -T postgres pg_isready -U correlis -d correlis >/dev/null 2>&1; do sleep 1; done
$compose exec -T postgres pg_restore -U correlis -d correlis --clean --if-exists --no-owner \
    < "$in/database.dump"
$compose run --rm --no-deps -T --entrypoint tar api -C /var/lib/correlis/evidence -xf - \
    < "$in/evidence.tar"
echo "restored from $in; start the stack with: $compose up -d"
