#!/bin/sh
# Generate the secret files deploy/compose.production.yaml mounts. Run once per deployment;
# existing files are never overwritten (rotating them is a deliberate, documented step).
#
# Compose bind-mounts secret files with their host permissions, and the containers run as
# non-root users, so the files are made readable (0444) inside a directory only its owner
# can enter (0700). Keep that directory on an encrypted, backed-up disk.
set -eu

dir="$(cd "$(dirname "$0")" && pwd)/secrets"
umask 077
mkdir -p "$dir"
chmod 700 "$dir"

random() { python3 -c 'import secrets; print(secrets.token_urlsafe(48))'; }

write() {
    name="$1"; value="$2"
    if [ -e "$dir/$name" ]; then
        echo "kept      $dir/$name"
        return
    fi
    printf '%s\n' "$value" > "$dir/$name"
    chmod 444 "$dir/$name"
    echo "created   $dir/$name"
}

if [ -e "$dir/postgres_password" ]; then
    password="$(cat "$dir/postgres_password")"
else
    password="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
fi
write postgres_password "$password"
write database_url "postgresql+psycopg://correlis:${password}@postgres:5432/correlis"
write credential_pepper "$(random)"
if [ ! -e "$dir/oidc_client_secret" ]; then
    : > "$dir/oidc_client_secret"
    chmod 444 "$dir/oidc_client_secret"
    echo "created   $dir/oidc_client_secret (empty; paste the provider's client secret if it issued one)"
fi
echo "Back up $dir somewhere safe: without credential_pepper, no issued token can be verified."
