# Local development

This page is for people developing Correlis. To simply try it, run `make try` and follow
the [user guide](docs/GUIDE.md#4-try-it-on-your-computer): it starts the database, the API,
the web app, the worker, and a local test sign-in page in one command.

Correlis is a FastAPI application with a PostgreSQL store, a projector worker, the
`correlis-admin` CLI, and a React web app served at `/app`.

## Requirements

- Python 3.11 or newer. Python 3.13 is supported and tested in CI.
- Docker Engine.
- Docker Compose 2.24 or newer (`docker compose version`). `make doctor` checks all of these
  and explains how to fix anything missing.
- GNU Make.

Check the local tools:

```bash
python3 --version
docker --version
docker compose version
```

## First-time setup

From the repository root:

```bash
make clean
make local-setup
make local-db
```

`make local-setup` performs the following actions:

- Creates `.venv` using the local `python3` interpreter.
- Installs the schema, ontology, store, API, and development dependencies.
- Creates `.env` from `.env.example` when `.env` does not exist.
- Generates a private local collector-credential pepper when the setting is blank.
- Preserves an existing `.env` and existing pepper.

The pepper is written only to the ignored `.env` file and is not printed.

`make local-db` performs the following actions:

- Starts PostgreSQL 16 through Docker Compose.
- Waits for PostgreSQL readiness.
- Creates the disposable `correlis_test` integration-test database when needed.
- Migrates the normal local `correlis` database to the current Alembic head.

Validate the setup:

```bash
make doctor
```

## Run the API

Start Correlis in the first terminal:

```bash
make run
```

Uvicorn runs with reload enabled at `http://localhost:8080`.

Open these browser locations:

- Swagger API documentation: `http://localhost:8080/docs`
- ReDoc documentation: `http://localhost:8080/redoc`
- Liveness: `http://localhost:8080/health/live`
- Readiness: `http://localhost:8080/health/ready`
- Core ontology: `http://localhost:8080/api/v1/ontology`
- Scenario list: `http://localhost:8080/api/v1/scenarios`
- Built demonstration scene: `http://localhost:8080/api/v1/scenarios/initial-access-demo/scene`

The demonstration replay WebSocket is:

```text
ws://localhost:8080/ws/scenarios/initial-access-demo/replay?speed=10
```

## Smoke-test the running API

With `make run` still active, use a second terminal:

```bash
make smoke
```

The smoke test checks:

- API liveness.
- Database and migration readiness.
- Ontology output.
- Scenario discovery.
- Attack-scene construction.

To test another host or port:

```bash
CORRELIS_BASE_URL=http://127.0.0.1:8080 make smoke
```

## Run the end-to-end demo

With `make run` still active and the database migrated, run:

```bash
make demo
```

The demo works in the `demo` tenant and is safe to re-run:

1. Registers one collector per scenario source, the entity, relationship, correlation
   (`correlis-sequence/3`), and Attack Scene projections at version `1`, and a
   `demo-analyst` operator with the `analyst` role.
2. Ingests `scenarios/initial-access-demo` through `POST /api/v1/observations` with
   per-source collector tokens, exactly like real collectors. On a re-run the
   observations are reported as `existing`.
3. Runs the projector worker in-process until the projections are current.
4. Reads the Attack Scene back through the operator API and prints its state,
   members, and state transitions.

It finishes by printing an `export CORRELIS_OPERATOR_TOKEN=...` line for a demo analyst
token and `curl` commands to explore the scene, its lineage, and the other operator
routes. Each run issues fresh collector and operator tokens that expire after one day;
they are for local use only. To keep projections current while you experiment, for
example after recording an analyst action, run `make worker` in another terminal.

## Run the web app

The investigation app in `web/` needs Node.js 20 or newer:

```bash
make web-install
make web-build      # the API serves web/dist at http://localhost:8080/app/
make web-dev        # or: Vite on http://localhost:5173/app/ with /api and /auth proxied
make web-test
```

Signing in needs an OpenID Connect provider. `make try` provides a local-only test provider
(`scripts/dev_idp.py`) and links the demo operators to it, which is the easiest way to work on
the web app: run `make try`, then `make web-dev` in another terminal for hot reload. To use
your own provider instead, set the OIDC settings (see the README's "Browser sign-in (OIDC)"
section) and link an identity with `correlis-admin operators link-oidc`. For plain-http local
development, set `CORRELIS_SESSION_COOKIE_SECURE=false`, because browsers do not send `Secure`
cookies over http.

## Run the automated tests

SQLite-backed unit and API tests:

```bash
make test
```

PostgreSQL integration tests:

```bash
make test-postgres
```

All tests and linting:

```bash
make test-all
make lint
```

The PostgreSQL integration suite may migrate, downgrade, and truncate the
`correlis_test` database. It does not use the normal local `correlis` database.

## Test collector authentication

Load `.env` into the current shell because direct CLI commands do not run through
Make:

```bash
set -a
source .env
set +a
```

Create a local collector:

```bash
.venv/bin/correlis-admin collectors create \
  --tenant-id tenant-a \
  --collector-id collector-1 \
  --name "Local Outrider" \
  --source outrider
```

Issue a credential:

```bash
.venv/bin/correlis-admin credentials issue \
  --tenant-id tenant-a \
  --collector-id collector-1 \
  --name local
```

The complete bearer token is displayed once. Copy it into the shell without
committing it anywhere:

```bash
export CORRELIS_COLLECTOR_TOKEN='correlis_v1...'
```

Verify authentication:

```bash
curl \
  -H "Authorization: Bearer $CORRELIS_COLLECTOR_TOKEN" \
  http://localhost:8080/api/v1/collectors/me
```

## Run the stack in containers

To run the API and projector worker in containers instead of on the host:

```bash
make local-setup   # if .env does not exist yet
make app-up
make demo          # optional: ingest the reference scenario
docker compose logs -f worker
make app-down
```

`make app-up` builds `correlis:local` and starts Compose's `app` profile: `migrate` applies
migrations and exits, then `api` (port 8080) and `worker` start. The worker is started with
`--wait-for-configuration`, so it logs that it is waiting until the Attack Scene projection is
registered (for example by `make demo`) instead of exiting. Stop the host `make run` first,
because both use port 8080, and stop any other PostgreSQL that uses port 5432.

If the image build fails with TLS certificate errors behind an intercepting proxy, pass the
proxy's CA bundle as an optional build secret; it is used only while installing packages and is
not stored in the image:

```bash
docker build --secret id=pip_ca,src=/path/to/ca-bundle.crt -t correlis:local .
docker compose --profile app up -d --no-build
```

## Stop or reset local services

Stop PostgreSQL while preserving its Docker volume:

```bash
make db-down
```

Delete the local PostgreSQL volume and all local Correlis database data:

```bash
docker compose down -v
```

Rebuild the Python environment after dependency or interpreter changes:

```bash
make clean
make local-setup
```

## Troubleshooting

### `make test` passes but warnings appear

Rebuild the virtual environment after pulling dependency changes:

```bash
make clean
make local-setup
make test
```

### Readiness returns HTTP 503

Run:

```bash
make local-db
```

Then confirm that `.env` contains nonblank values for:

```text
CORRELIS_DATABASE_URL
CORRELIS_CREDENTIAL_PEPPER
```

The liveness and scenario endpoints can operate without full database readiness,
but ingestion, collector authentication, queries, and streaming require the
configured and migrated database.

### Port 5432 is already in use

Another PostgreSQL on this computer holds the port; `make local-db` detects it and stops. Either
stop it (`sudo systemctl stop postgresql`), or give Correlis's database another port and keep
the other one running:

```bash
sed -i 's#@localhost:5432/#@localhost:55432/#' .env && echo CORRELIS_DB_PORT=55432 >> .env
docker compose down && make local-db
```

`CORRELIS_DB_PORT` sets the host port Compose publishes; both database URLs in `.env` must use
the same port.

### Port 8080 is already in use

Stop the other service or run Uvicorn directly on another port:

```bash
PYTHONPATH=packages/correlis-schema/src:packages/correlis-ontology/src:packages/correlis-store/src:services/api/src \
.venv/bin/python -m uvicorn correlis_api.app:app --host 0.0.0.0 --port 8081 --reload
```

Then run:

```bash
CORRELIS_BASE_URL=http://localhost:8081 make smoke
```
