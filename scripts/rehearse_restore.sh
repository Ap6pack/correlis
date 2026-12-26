#!/usr/bin/env bash
# Rehearse backup, upgrade, rollback, and disaster recovery of the production stack.
#
#   scripts/rehearse_restore.sh <old-image> [new-image]
#
# Without a new image, it builds a stand-in for the next release: the old image plus a migration
# that adds a table referencing existing rows, which is what makes a rollback hard.
#
# Runs deploy/compose.production.yaml with its own project name, secrets, and volumes in a
# temporary directory, so an existing deployment's data and secrets are never touched. Caddy is
# published on two free ports picked at start, so it runs beside anything already listening on
# 80 or 443 (CI runners can have a service on 127.0.0.2:443). Everything it creates is removed
# at the end.
set -euo pipefail

old="${1:?usage: scripts/rehearse_restore.sh <old-image> [new-image]}"
new="${2:-}"
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
export COMPOSE_PROJECT_NAME="correlis-rehearsal-$$"
unset CORRELIS_ENV_FILE CORRELIS_IMAGE
# Two ports that are free on every address, for Caddy's HTTP and HTTPS listeners.
free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("", 0)); print(s.getsockname()[1])'; }
CORRELIS_HTTP_PORT="$(free_port)"
CORRELIS_HTTPS_PORT="$(free_port)"
while [ "$CORRELIS_HTTPS_PORT" = "$CORRELIS_HTTP_PORT" ]; do CORRELIS_HTTPS_PORT="$(free_port)"; done
export CORRELIS_HTTP_PORT CORRELIS_HTTPS_PORT REHEARSE_PORT="$CORRELIS_HTTPS_PORT"

cc() { docker compose -f "$work/deploy/compose.production.yaml" --env-file "$work/deploy/production.env" "$@"; }
admin() { cc exec -T api correlis-admin "$@"; }
client() { python3 "$root/scripts/rehearse_client.py" "$@"; }
# Hide a command's output unless it fails; then show all of it.
quiet() { "$@" > "$work/quiet.log" 2>&1 || { cat "$work/quiet.log" >&2; return 1; }; }
step() { printf '\n[%3ss] %s\n' "$SECONDS" "$*"; }
# `down -v` can leave the unused anonymous volumes the image declares, so remove those too.
destroy() {
    volumes="$(cc ps -aq | xargs -r docker inspect -f '{{range .Mounts}}{{.Name}} {{end}}')"
    cc down -v --remove-orphans >/dev/null 2>&1
    # shellcheck disable=SC2086
    [ -z "${volumes// /}" ] || docker volume rm $volumes >/dev/null 2>&1 || true
}
cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        echo "REHEARSAL FAILED" >&2
        cc ps -a >&2 || true
        ss -Hanp "( sport = :$CORRELIS_HTTP_PORT or sport = :$CORRELIS_HTTPS_PORT )" >&2 || true
        cc logs --no-color --tail 30 migrate api worker >&2 || true
    fi
    destroy || true
    [ -z "${built:-}" ] || docker image rm "$built" >/dev/null 2>&1 || true
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT

use_image() { sed -i "s#^CORRELIS_IMAGE=.*#CORRELIS_IMAGE=$1#" "$work/deploy/production.env"; }

start() {
    quiet cc up -d --quiet-pull
    for _ in $(seq 60); do
        if cc exec -T caddy cat /data/caddy/pki/authorities/local/root.crt > "$work/ca.crt" 2>/dev/null &&
            curl -fsS --noproxy '*' --cacert "$work/ca.crt" "https://localhost:$CORRELIS_HTTPS_PORT/health/ready" >/dev/null 2>&1; then
            return
        fi
        sleep 1
    done
    echo "the stack did not become ready" >&2
    return 1
}

# One line per table (rows, content hash) and one per evidence file.
fingerprint() {
    cc exec -T postgres psql -U correlis -d correlis -qAt > "$1" <<'SQL'
SELECT format(
    'SELECT %L, count(*), md5(coalesce(string_agg(t::text, E''\n'' ORDER BY t::text), '''')) FROM %I t;',
    tablename, tablename)
FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename
\gexec
SQL
    cc run --rm --no-deps -T --entrypoint sh api -c 'cd /var/lib/correlis/evidence && find . -type f -exec sha256sum {} + | sort -k2' >> "$1" 2> "$work/run.log" ||
        { cat "$work/run.log" >&2; return 1; }
}

# Every table must match exactly and every earlier evidence file must be intact. Restoring only
# adds evidence, so files uploaded after the backup may remain; the database ignores them.
same() {
    diff <(grep '|' "$1") <(grep '|' "$2") || { echo "tables differ: $3" >&2; return 1; }
    missing="$(comm -23 <(grep -v '|' "$1" | sort) <(grep -v '|' "$2" | sort))"
    [ -z "$missing" ] || { printf 'evidence lost: %s\n%s\n' "$3" "$missing" >&2; return 1; }
    echo "identical: $(grep -c '|' "$1") tables, $(grep -vc '|' "$1") evidence files"
}

rollback() {
    use_image "$1"
    quiet cc stop api worker caddy
    "$work/deploy/restore.sh" "$work/backup"
    start
}

build_next_release() {
    head="$(docker run --rm "$old" alembic heads | cut -d' ' -f1)"
    mkdir "$work/next"
    cat > "$work/next/rehearsal.py" <<PY
from alembic import op

revision = "rehearsal_next"
down_revision = "$head"
branch_labels = None
depends_on = None


def upgrade():
    op.execute(
        "CREATE TABLE rehearsal_notes (tenant_id varchar(128), observation_id varchar(128),"
        " PRIMARY KEY (tenant_id, observation_id),"
        " FOREIGN KEY (tenant_id, observation_id) REFERENCES observations)"
    )
    op.execute("INSERT INTO rehearsal_notes SELECT tenant_id, observation_id FROM observations")


def downgrade():
    op.execute("DROP TABLE rehearsal_notes")
PY
    printf 'FROM %s\nCOPY rehearsal.py /app/migrations/versions/\n' "$old" > "$work/next/Dockerfile"
    built="$COMPOSE_PROJECT_NAME:next"
    docker build -q -t "$built" "$work/next" > /dev/null
    new="$built"
}

refuses() {
    fingerprint "$work/untouched"
    if "$work/deploy/restore.sh" "$2" > "$work/refusal" 2>&1; then
        echo "restore should have refused: $1" >&2
        return 1
    fi
    echo "refused ($1): $(tail -1 "$work/refusal")"
    fingerprint "$work/still-untouched"
    same "$work/untouched" "$work/still-untouched" "refused restore ($1)"
}

[ -n "$new" ] || build_next_release
cp -r "$root/deploy" "$work/deploy"
rm -rf "$work/deploy/secrets" "$work/deploy/backups"
"$work/deploy/init-secrets.sh" >/dev/null
sed -e 's/^CORRELIS_DOMAIN=.*/CORRELIS_DOMAIN=localhost/' -e 's/^CORRELIS_TLS=.*/CORRELIS_TLS=internal/' \
    "$root/deploy/production.env.example" > "$work/deploy/production.env"
export REHEARSE_CA="$work/ca.crt"

step "start $old and load data"
use_image "$old"
start
token() { python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])'; }
{
    admin operators create --operator-id ada --display-name Ada
    admin operators grant --operator-id ada --tenant-id acme --role admin
    admin collectors create --tenant-id acme --collector-id c1 --name C1 --source rehearsal
    admin entity-projection register --version 1
    admin relationship-projection register --version 1
    admin correlation-projection register --version 1 --relationship-projection-version 1 --ruleset-version 3
    admin attack-scene-projection register --version 1 --entity-projection-version 1 \
        --relationship-projection-version 1 --correlation-projection-version 1
} > /dev/null
REHEARSE_COLLECTOR_TOKEN="$(admin credentials issue --tenant-id acme --collector-id c1 --name t | token)"
REHEARSE_OPERATOR_TOKEN="$(admin operator-credentials issue --operator-id ada --name t | token)"
export REHEARSE_COLLECTOR_TOKEN REHEARSE_OPERATOR_TOKEN
client load

step "back up"
fingerprint "$work/before"
"$work/deploy/backup.sh" "$work/backup" > /dev/null
fingerprint "$work/after-backup"
same "$work/before" "$work/after-backup" "backup changed the running system"

step "upgrade to $new"
use_image "$new"
start
client verify
client send -after-upgrade

step "a restore that cannot succeed leaves the data alone"
quiet cc stop worker  # it would still be projecting; the API alone keeps the database in use
refuses "API still running" "$work/backup"
cp -r "$work/backup" "$work/broken"
truncate -s -2000 "$work/broken/database.dump"
refuses "checksum mismatch" "$work/broken"
(cd "$work/broken" && sha256sum database.dump evidence.tar > SHA256SUMS)
quiet cc stop api worker caddy
refuses "damaged dump" "$work/broken"

step "roll back to $old from the backup"
rollback "$old"
fingerprint "$work/rolled-back"
same "$work/before" "$work/rolled-back" "rollback"
client verify
client send -after-upgrade  # its evidence files are still on disk, its rows are not

step "upgrade to $new again"
use_image "$new"
start
client verify

step "lose the host: delete every volume, then restore on $old and upgrade"
destroy
rollback "$old"
fingerprint "$work/recovered"
same "$work/before" "$work/recovered" "disaster recovery"
client verify
use_image "$new"
start
client verify

step "rehearsal passed"
