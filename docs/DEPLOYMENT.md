# Deploying Correlis

This guide runs Correlis on a single host with Docker Compose, behind TLS. The files it uses
are in [`deploy/`](../deploy). Every step was run end to end against the stack those files
create: start-up, sign-in paths, evidence download, server push through the proxy, an API
restart under load, and a full backup, destroy, and restore.

Correlis is pre-alpha. Read [Limits](#limits-of-a-single-host-deployment) before you rely on
it. New to Correlis? Start with the [user guide](GUIDE.md), which explains what it does and
lets you try it locally first. Do not deploy with `make try`: its test sign-in page has no
passwords and exists only for trying Correlis on one computer.

## What runs

```
 browsers, collectors ──HTTPS──▶ caddy :443 ──HTTP──▶ api :8080 ──▶ postgres
                                (TLS, HSTS,            │  ▲
                                 route filter)         ▼  │
                                                 evidence volume     worker ──▶ postgres
```

| Service | Role | State |
| --- | --- | --- |
| `caddy` | TLS termination, HTTP → HTTPS, HSTS, blocks demo-only routes, holds requests while the API restarts | `caddy-data` (certificates) |
| `migrate` | `alembic upgrade head`, run to completion before `api` and `worker` start | none |
| `api` | HTTP API and web app (`/app`) | `evidence` volume |
| `worker` | `correlis-admin worker run`: keeps projections current | none |
| `postgres` | All records, projections, audit trails | `postgres-data` |

Only Caddy publishes ports. The Correlis containers run as uid 10001 with a read-only root
filesystem, no Linux capabilities, and `no-new-privileges`.

## Requirements

- A Linux host with Docker Engine and the Compose plugin, ports 80 and 443 reachable, and a DNS
  name pointing at it. Small teams fit in 2 vCPU and 4 GB of memory.
- The Correlis image: build it with `make image`, or push that image to your registry
  and pin it by tag or digest in `CORRELIS_IMAGE`.
- An OpenID Connect provider for browser sign-in (optional: operators can use bearer tokens).

## First start

```bash
deploy/init-secrets.sh                           # creates deploy/secrets/ (see Secrets)
cp deploy/production.env.example deploy/production.env
$EDITOR deploy/production.env                    # domain, TLS mode, image, OIDC
docker compose -f deploy/compose.production.yaml --env-file deploy/production.env up -d
```

`CORRELIS_TLS` is an e-mail address for an ACME certificate (Let's Encrypt or ZeroSSL), or
`internal` for a certificate from Caddy's private CA when you test on a private network.

Every command below assumes this alias:

```bash
alias cc='docker compose -f deploy/compose.production.yaml --env-file deploy/production.env'
```

Check the stack:

```bash
cc ps                                            # api healthy, migrate exited 0
curl https://correlis.example.com/health/ready   # {"status":"ready",...}
```

### Bootstrap the first administrator, collectors, and projections

The admin CLI runs inside the API container, with the same secrets:

```bash
cc exec api correlis-admin operators create --operator-id alice --display-name "Alice Admin"
cc exec api correlis-admin operators grant --operator-id alice --tenant-id acme --role admin
cc exec api correlis-admin operators link-oidc --operator-id alice \
  --issuer https://login.example.com --subject <alice's subject claim>
```

Alice can now sign in at `https://<domain>/app/` and grant other operators from the **Admin**
tab. Operators, collectors, and their credentials are still created with the CLI:

```bash
cc exec api correlis-admin collectors create --tenant-id acme --collector-id edr-1 \
  --name "EDR" --source edr
cc exec api correlis-admin credentials issue --tenant-id acme --collector-id edr-1 --name primary
```

The token is printed once; hand it to the collector through your secret manager. Then register
the projection chain (entity, relationship, correlation, and Attack Scene; see the README's
projection sections). The worker starts with `--wait-for-configuration`, so it waits until
the Attack Scene version in `CORRELIS_WORKER_SCENE_VERSION` exists, then keeps it current.

## Secrets

Secret settings are read from files. For each of `CORRELIS_DATABASE_URL`,
`CORRELIS_CREDENTIAL_PEPPER`, and `CORRELIS_OIDC_CLIENT_SECRET`, Correlis reads either the
variable or `<NAME>_FILE`, a path whose contents are the value (one trailing newline is
removed). Setting both is an error. The production Compose file mounts Docker secrets at
`/run/secrets/` and sets only the `_FILE` variables, so secrets never appear in
`docker inspect` or the process environment.

`deploy/init-secrets.sh` creates:

| File | Contents |
| --- | --- |
| `postgres_password` | Random password for the `correlis` database role |
| `database_url` | SQLAlchemy URL using that password |
| `credential_pepper` | Random HMAC key for every collector and operator token and session |
| `oidc_client_secret` | Empty; paste the provider's client secret if it issued one, and set `CORRELIS_OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret` |

Compose bind-mounts these files with their host permissions, and the containers run as
non-root users, so the files are readable (0444) inside a directory only its owner can enter
(0700). Keep that directory on an encrypted disk, back it up separately from the data, and
never commit it (`.gitignore` already excludes it).

**The pepper cannot be rotated in place.** Every token and session digest depends on it.
Changing it invalidates all collector tokens, operator tokens, and browser sessions; reissue
collector credentials and operator tokens afterwards. Losing it has the same effect, which is
why backups must include it.

To change the database password: set it with `ALTER ROLE correlis PASSWORD '...'` in
`cc exec postgres psql -U correlis`, write the new value to `postgres_password` and the new URL
to `database_url`, then `cc up -d --force-recreate api worker`.

## TLS and the proxy

[`deploy/Caddyfile`](../deploy/Caddyfile) obtains and renews certificates, redirects HTTP to
HTTPS, and sets HSTS. The API also sets its own security headers (a strict
Content-Security-Policy on `/app`, `nosniff`, and download-only headers on evidence).

If you use another proxy or load balancer, it must:

- Terminate TLS and send `X-Forwarded-For`. Set `FORWARDED_ALLOW_IPS` on the API to the
  proxy's address (the Compose file uses `*` because only the proxy can reach the API).
- Not buffer responses on `/api/v1/tenants/*/events` and `/api/v1/streams/observations`:
  they are server-sent event streams. Allow idle connections of at least 60 seconds; the
  server sends keepalives every 15.
- Accept request bodies up to `CORRELIS_EVIDENCE_MAX_BYTES` (10 MiB by default) for evidence
  uploads.
- Return 404 for `/docs`, `/redoc`, `/openapi.json`, `/api/v1/scenarios*`, and `/ws/*`. These
  serve interactive API documentation and the built-in synthetic demo scenario without
  authentication, and production does not need them.

Keep `CORRELIS_SESSION_COOKIE_SECURE=true` (the default). Register
`https://<domain>/auth/callback` as the OIDC redirect URI, and set
`CORRELIS_OIDC_REDIRECT_URI` to exactly that.

## Backups and restore

```bash
deploy/backup.sh                                  # writes deploy/backups/<UTC timestamp>/
```

The script writes a PostgreSQL custom-format dump, then a tar of the evidence volume, then
`SHA256SUMS`. The order matters: evidence files are written before their database rows and
never change, so copying the volume after the dump guarantees every evidence row in the dump
has its file. Run it from cron or a systemd timer, copy the output off the host, and keep
`deploy/secrets/` backed up separately.

To restore, onto the same host or a new one with the same `deploy/secrets/`:

```bash
cc stop api worker caddy
deploy/restore.sh deploy/backups/<timestamp>       # verifies checksums, restores both
cc up -d
```

The dump is loaded into a separate database that replaces the live one only after it has loaded
completely. A damaged backup, or a stack that is still running, therefore stops the restore
before any record changes. Allow free disk space for a second copy of the database. Evidence
files are only ever added: files uploaded after the backup stay on the volume, unreachable until
a collector sends the same content again.

Restored collector and operator tokens keep working only if `credential_pepper` is the same.
Test a restore regularly: a backup you have never restored is a hope, not a backup.

### Rehearsal

`scripts/rehearse_restore.sh <old-image> [new-image]` runs the commands on this page against a
throwaway stack with its own secrets and volumes, published on two free ports it picks, so it can
run beside an existing deployment. It
loads observations, evidence, and an analyst decision through Caddy, then:

1. backs up, upgrades to the new image, and adds more data;
2. checks that a restore is refused, with the data untouched, while the API is running, when a
   checksum does not match, and when the dump is damaged;
3. rolls back to the old image from the backup, then upgrades again;
4. deletes every volume, restores, and upgrades.

After each restore it compares every table row and evidence file with the state before the
upgrade, and checks that existing tokens, the scene, and evidence downloads still work. Without a
new image it stands in for the next release by adding a migration to the old one. CI runs that
form on every change.

Recorded runs, 2026-12-25, on one Linux host with Docker 29.10 and PostgreSQL 16:

| From | To | Result |
| --- | --- | --- |
| `c8899ab` | `da14283` (observation outcomes, no migration) | Passed: 38 tables and 7 evidence files identical after rollback and after losing the host |
| `da14283` | `da14283` plus a migration | Failed with the earlier `restore.sh`, which left a partly restored database; passed after the fix |

These use a small data set and one host. They do not measure restore time for a large database
or cover moving to a second machine.

## Upgrades

```bash
deploy/backup.sh
# set CORRELIS_IMAGE to the new tag or digest in deploy/production.env, or rebuild correlis:local
cc up -d
```

`migrate` runs `alembic upgrade head` before the new `api` and `worker` start. Migrations are
forward-only in production; to roll back, restore the backup taken before the upgrade and run
the previous image. Projection versions and Attack Scene policies are immutable, so an upgrade
never changes stored projections; adopt new behaviour by registering new versions.

While the API restarts, Caddy holds incoming requests (up to 20 seconds) and retries them, so
clients see a pause of a few seconds rather than errors. Server-sent event streams drop and
reconnect, and the web app falls back to polling until they do.

## Limits of a single-host deployment

- **Run one API container.** Rate limits, stream connection limits, and the evidence store are
  per process. Several API processes would each enforce their own budgets, and they would need
  a shared evidence volume. The Compose file runs one.
- **Workers may run concurrently.** Each projector batch takes an exclusive row lock on its
  checkpoint and other runners skip it, so a second worker or a manual batch command is safe,
  but it adds no throughput for one projection chain.
- **Evidence lives on a local volume.** There is no retention policy or object-storage backend
  yet; size the volume for your collectors' uploads.
- **PostgreSQL is a single instance.** Use your platform's managed PostgreSQL or replication if
  you need high availability; point `database_url` at it and drop the `postgres` service.

## Monitoring

- `GET /health/live` (process up) and `GET /health/ready` (database reachable and migrated).
- The web app's **Admin** tab: projector status, this tenant's backlog and projector failures,
  collectors' last sign-in, latest event, and rejected sign-ins in the last 24 hours.
- Logs: `cc logs api worker`. The API logs one line per request with the client address from
  `X-Forwarded-For`; the worker logs progress per projector and any halt, pause, or failure.
  Logs rotate at 20 MB × 5 files per container.
- Audit trails in the database: `collector_auth_events`, `operator_auth_events`,
  `operator_grant_events`, `collector_admin_events`, and `evidence_content_access_events`.

## Checklist

- [ ] DNS points at the host; `CORRELIS_TLS` is an ACME e-mail address, not `internal`.
- [ ] `deploy/secrets/` exists, is 0700, is on an encrypted disk, and is backed up.
- [ ] `CORRELIS_IMAGE` is pinned by tag or digest.
- [ ] OIDC redirect URI registered and set; at least one admin can sign in.
- [ ] `/docs`, `/openapi.json`, and `/api/v1/scenarios` return 404 from outside.
- [ ] `deploy/backup.sh` runs on a schedule, its output leaves the host, and a restore has been
      tested.
- [ ] Someone watches the Admin tab or the logs for projector failures and rejected sign-ins.
