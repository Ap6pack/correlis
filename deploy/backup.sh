#!/bin/sh
# Back up a running production stack: PostgreSQL, then the evidence volume.
#
#   deploy/backup.sh [backup-dir]     # default: deploy/backups/<UTC timestamp>
#
# Order matters. Evidence files are written before their database rows and are never
# changed, so copying evidence after the database dump guarantees that every evidence row
# in the dump has its file. The dump is PostgreSQL custom format (pg_restore). Secrets are
# not included; back up deploy/secrets separately, and keep both somewhere encrypted.
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
compose="docker compose -f $here/compose.production.yaml --env-file ${CORRELIS_ENV_FILE:-$here/production.env}"
out="${1:-$here/backups/$(date -u +%Y%m%dT%H%M%SZ)}"
umask 077
mkdir -p "$out"

$compose exec -T postgres pg_dump -U correlis -d correlis --format=custom > "$out/database.dump"
$compose exec -T api tar -C /var/lib/correlis/evidence -cf - . > "$out/evidence.tar"
(cd "$out" && sha256sum database.dump evidence.tar > SHA256SUMS)
echo "backup written to $out"
ls -l "$out"
