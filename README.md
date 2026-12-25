# Correlis

> **See the attack as a system.**

Correlis is an open, self-hosted tool for security teams. Your security tools (scanners,
intrusion detection, endpoint agents, login logs) send it what they see. Correlis connects
those separate signals into **Attack Scenes**: the story of one attack, showing which
machines, accounts, and addresses are involved, how they connect, in what order things
happened, and the evidence for every step. Analysts investigate scenes in a web app, record
decisions, and challenge conclusions they disagree with.

Correlis uses fixed, published rules rather than guesswork or AI, so the same data always
produces the same scenes, and every conclusion can be traced to raw evidence. It is not a
SIEM replacement, a detection product, or an LLM that invents incidents.

## Start here

| You want to | Read |
| --- | --- |
| Understand what Correlis does, try it on your computer in minutes, and learn every screen | **[User guide](docs/GUIDE.md)** |
| Run it for a team, behind TLS, with backups | [Deployment guide](docs/DEPLOYMENT.md) |
| Send data to it or use its API | This README, from [Authenticated observation ingestion](#authenticated-observation-ingestion) onwards |
| Develop Correlis | [Local development](LOCAL_DEVELOPMENT.md) and [Contributing](CONTRIBUTING.md) |
| Understand the design | [Architecture](docs/ARCHITECTURE.md) and [Data model](docs/DATA_MODEL.md) |

## Product state

**Pre-alpha.** The full path from collectors to an investigation web app works and is
tested, but Correlis is young. What exists today:

- **Ingestion:** tenant-scoped collector authentication; single and batch observation
  ingestion into an immutable PostgreSQL store; collector readback and a resumable
  server-sent-event stream; raw evidence upload with hash verification.
- **Processing:** a durable, commit-ordered ingest sequence; versioned entity, relationship,
  correlation, and Attack Scene projections with full lineage, kept current by a projector
  worker; three deterministic correlation rules (`COR-SEQ-001` exploit, `COR-SEQ-002`
  compromise, `COR-SEQ-003` lateral movement).
- **Attack Scenes:** built from those rules, with incident states (observed, confirmed,
  contained, closed); analyst reviews that prune disputed relationships and withdraw scenes
  whose root is disputed (policy v2); search and filters.
- **People and access:** operators separate from collectors, with per-tenant viewer, analyst,
  and admin roles; OpenID Connect browser sign-in or bearer tokens; audited actions,
  reviews, evidence downloads, and administration; per-principal rate limits.
- **Web app** (`/app`): scene list and search, attack graph, timeline, actions, relationship
  review, entity and evidence pages, live updates pushed from the server, and an Admin tab
  for projector health, collectors, and access.
- **Operations:** a container image, Compose stacks for local use and for a hardened
  single-host production deployment with TLS, file-based secrets, and backup and restore.

Not yet built:

- Ready-made connectors for security products: collectors send observations in Correlis's
  format through the API (see the [user guide](docs/GUIDE.md#7-sending-your-own-data)).
- Entity resolution: the same machine reported under different names stays separate.
- Rules beyond the three above, and pruning disputed edges in the correlation projection
  itself (scenes already discount them).
- Changing projector or correlation configuration, pausing projectors, or retrying failures
  over HTTP; these are `correlis-admin` operations.
- High availability: the documented deployment is one host with one API process.
- The optional AI analyst service described in the architecture.

## What makes Correlis different

Correlis maintains three states in one operational model:

1. **Possible** — exposure and access paths that could be used.
2. **Observed** — behaviors directly seen in telemetry.
3. **Confirmed** — conclusions backed by evidence or analyst confirmation.

Every relationship carries its source, timestamps, confidence, derivation
method, and evidence references. AI-generated interpretation is visually and
structurally separate from observed facts.

## Quick start

To try Correlis in a browser with an example attack (needs Python 3.11+, Docker, Node.js 20+):

```bash
make try          # then open http://localhost:8080/app/ and click Sign in
```

The [user guide](docs/GUIDE.md#4-try-it-on-your-computer) explains what this starts and what
to look at. `make try` uses a local-only test sign-in page; real deployments use your
identity provider.

For development without the database (Python 3.11+ only):

```bash
make install
make test
make run
```

`make run` serves the API at `http://localhost:8080` with interactive API documentation at
`/docs`. The built-in synthetic scenario is also available without a database, for contract
and demo purposes: `/api/v1/scenarios`, `/api/v1/scenarios/initial-access-demo/scene`, and a
WebSocket replay at `ws://localhost:8080/ws/scenarios/initial-access-demo/replay?speed=10`.
With PostgreSQL running and migrated (`make local-setup`, `make local-db`; see
[LOCAL_DEVELOPMENT.md](LOCAL_DEVELOPMENT.md)), `make demo` ingests the reference scenario
through the collector API, runs the projector worker, and prints the persistent Attack Scene
together with an analyst token for exploring the operator API.

### Run everything in containers

For a TLS-terminated, hardened single-host deployment with file-based secrets, backups, and
upgrades, follow [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and the files in `deploy/`. The
stack below is for local development and evaluation.

The `Dockerfile` builds one image with the API, `correlis-admin`, the projector worker,
migrations, and the reference scenarios. It runs as an unprivileged user. Compose runs the
application services under the `app` profile, so `make db-up` still starts PostgreSQL alone:

```bash
make local-setup        # creates .env with a generated credential pepper
make app-up             # builds correlis:local, migrates, starts api and worker
make demo               # ingest the reference scenario and print the Attack Scene
make app-down
```

`app-up` runs `migrate` (`alembic upgrade head`) to completion before starting `api` on port 8080
and `worker`, which runs `correlis-admin worker run --attack-scene-version 1
--wait-for-configuration`. The worker waits until that Attack Scene projection is registered,
then keeps the projections current; it stops cleanly on `docker compose stop`. Settings come
from `.env`; Compose overrides the database URL to reach its `postgres` service.

## Repository layout

```text
packages/correlis-schema/   Stable cyber contracts
packages/correlis-ontology/ Versioned object, relationship, and action semantics
packages/correlis-store/    Persistence, projectors, correlation, and Attack Scenes
services/api/               HTTP API, collector stream, and correlis-admin CLI
web/                        Investigation web app (React and TypeScript), served at /app
migrations/                 Alembic database migrations
scenarios/                  Reproducible attack scenarios
scripts/                    make try, the demo, local bootstrap, and smoke-test helpers
deploy/                     Production Compose stack, Caddy config, secrets and backup scripts
docs/                       User guide, deployment guide, architecture, and data model
```

## Ontology-driven operational model

Correlis uses one shared operational model for collectors, deterministic rules, APIs, and the web app. The versioned core ontology documents entity types, identity candidates, valid directed relationship source and target types, and evidence-backed operational actions. Identity candidates describe future entity-resolution inputs; they do not automatically merge entities or replace explicit entity IDs.

Operational actions are attributable to an actor and target, require evidence, and require reasons for sensitive decisions. Actions become new `analyst_action` observations so decisions are auditable facts rather than rewrites of historical records. The machine-readable contract is available from `GET /api/v1/ontology`.

## Development principles

- Evidence before explanation.
- Deterministic correlation before probabilistic interpretation.
- Replayability is a core feature, not a debugging afterthought.
- Raw evidence is immutable; projections can be rebuilt.
- Collectors are replaceable and cannot define the canonical model.
- No external AI dependency for detection, correlation, or replay.

## License

Apache License 2.0. See [LICENSE](LICENSE).

## Persistence development

The durable observation and evidence-reference store is developed against PostgreSQL. The
`correlis` database is the normal local development database.

```bash
cp .env.example .env
make db-up
make migrate
```

Optional PostgreSQL integration tests use a separate disposable `correlis_test`
database. With the Docker PostgreSQL service running, create it once with:

```bash
docker compose exec postgres createdb -U correlis correlis_test || true
make test-postgres
```

PostgreSQL integration tests may migrate, downgrade, and truncate the test tables
in `correlis_test`. The normal `make test` command remains SQLite-backed and does
not require PostgreSQL.

The API's ingestion, readback, and stream endpoints and all `correlis-admin`
projector commands use this database. Scenario endpoints remain file-backed.

## API health checks

The API exposes three health-check endpoints:

- `GET /health` remains available for compatibility and reports API liveness.
- `GET /health/live` reports that the API process is operating; it does not access PostgreSQL or the filesystem.
- `GET /health/ready` reports whether the API is ready for database-backed operational endpoints by checking that PostgreSQL is configured, reachable, and at the expected Alembic migration head.

Readiness checks never create tables or run migrations. Operators must run `make migrate` as a separate deployment step before expecting readiness to pass. The health, ontology, and synthetic scenario endpoints work without a database; endpoints that read or write Correlis data need it reachable and migrated.

## Investigation web app

`web/` is a React and TypeScript application (Vite) for operators. The API serves its build at
`/app` when `CORRELIS_WEB_DIR` (default `./web/dist`) contains one, and the container image
includes it. It currently provides:

- Sign-in through the OIDC flow below, and sign-out.
- Tenant selection from the operator's grants.
- Attack Scene lists, newest activity first, with search by entity ID or label and filters for
  state, review (disputed or not), activity dates (UTC days), and withdrawn scenes. Filters live
  in the URL (`#/t/<tenant>?q=web-01&review=disputed`), so a filtered view can be bookmarked
  or shared, and live updates keep refreshing the filtered first page.
- Scene detail: an attack graph (entities as nodes laid out along the attack chain; observed,
  deterministic, and analyst-disputed edges styled distinctly; every node and edge links to its
  detail page), a timeline of contributing observations marking the ones that changed scene state
  and showing analyst decisions (contained, closed, and review-driven changes) as diamonds, with
  decisions made after the attack window placed in order on a segment after an axis break, the
  state history with who changed the state and when, the analyst review summary, member
  relationships by type and endpoints with their review status, entities by label, observations,
  and action history. Scene lineage responses include each member edge's endpoints, type,
  provenance, and rule, each member entity's type and label, and for each state transition a
  `trigger`: `kind` (`observation` or `analyst_action`), `occurred_at`, and for analyst actions the
  `action_type`, `actor_display_name`, and target (`attack_scene` or `relationship` and its ID).
- For `analyst` and `admin` roles, `mark_contained`, `close_scene`, and `request_evidence` actions
  with a required reason. Each submission sends the CSRF token and a fresh `Idempotency-Key`.
- A Relationships tab: a list filterable by provenance with review badges, and relationship detail
  showing observations, evidence, the deterministic derivation with links to its supporting
  relationships, and the review history. Analysts can confirm, reject, or suppress there.
- Entity pages with attributes, identity claims, and contributing observations, linked from scenes
  and relationships.
- Evidence pages, linked from relationship detail, with the reference metadata (type, source,
  locator, collection time, SHA-256) and, when the collector uploaded it, a download of the raw
  content.

```bash
make web-install && make web-build   # then `make run` and open http://localhost:8080/app/
make web-dev                          # Vite dev server on :5173, proxying /api and /auth to :8080
make web-test                         # typecheck and component tests
```

Views stay current without reloading. The scene list, scene detail, and relationship detail
subscribe to the tenant's event stream (below) and refetch as soon as the server reports a
relevant change: a scene the projector updated, or an analyst action on the scene, one of its
relationships, or the relationship shown. The **Live** indicator shows `push` while the stream is
connected. Without it (a refused or failed stream, or a browser without `EventSource`), views fall
back to polling every 10 seconds (scene detail) or 15 seconds (scene list), and the stream is
retried after 30 seconds; while it is connected they still poll once a minute as a safety net.
Polling pauses while the tab is hidden and refreshes as soon as it is visible again. The **Live**
toggle, remembered per browser, turns all of this off. Refreshes never overlap, replace data only
when it changed, and keep an analyst's unsaved reason. A failed background refresh keeps the
current view and shows that it is retrying.

### Operator event stream

`GET /api/v1/tenants/{tenant_id}/events` (any tenant grant; session cookie or bearer token) is a
server-sent event stream of change *notifications*. It carries identifiers only; clients refetch
through the normal authorized read APIs.

| Event | Data |
| --- | --- |
| `ready` | `request_id`, `tenant_id`; sent on every (re)connect, after which clients refetch once |
| `scenes_changed` | `scenes`: `projection_version`, `scene_id`, `state` for each Attack Scene the projector updated |
| `actions_recorded` | `actions`: `target_type` (`attack_scene` or `relationship`), `target_id`, `action_type` |
| `resync` | Too much changed to list; refetch everything shown |
| `stream_closed` | `code` is `stream_lifetime_reached` (reconnect) or `operator_access_inactive` |
| `stream_error` | The server could not read changes; retry later |

The server checks for changes every `CORRELIS_OPERATOR_STREAM_POLL_SECONDS` (default 2), sends a
keepalive comment when quiet, rechecks the credential or session and the tenant grant every
`CORRELIS_STREAM_AUTH_RECHECK_SECONDS`, and ends each stream after 30 minutes so the browser
reconnects through full authentication. There is no replay cursor: a reconnect starts with
`ready`. Streams are limited to `CORRELIS_OPERATOR_STREAM_MAX_CONNECTIONS` (default 200) in total
and `CORRELIS_OPERATOR_STREAM_MAX_CONNECTIONS_PER_OPERATOR` (default 6) per operator across
tenants; beyond that the request gets `429` with `Retry-After`. Scene changes are found by the
projector's `updated_at` stamps, re-read over a 30-second overlap window and de-duplicated, so a
late-committing projector transaction is still reported; analyst actions are found by ingest
sequence. Each API process polls the database itself, so several processes need no shared
broker.

Responses under `/app` carry a strict Content-Security-Policy (`default-src 'self'`, no inline
scripts or styles, `frame-ancestors 'none'`) plus `nosniff`, `no-referrer`, and `DENY` framing
headers. The bundle renders all API data as text.

## Browser sign-in (OIDC)

Operators can sign in from a browser through any standards OpenID Connect provider. Correlis
uses the authorization-code flow with PKCE (S256), `state`, and `nonce`, and validates the ID
token's asymmetric signature (from the provider's JWKS), exact issuer, client audience (and `azp`
when several audiences are present), expiry, and nonce. Configure:

| Setting | Notes |
|---|---|
| `CORRELIS_OIDC_ISSUER` | Must use https (http only for loopback hosts); must equal the discovery `issuer`. |
| `CORRELIS_OIDC_CLIENT_ID` / `CORRELIS_OIDC_CLIENT_SECRET` | The secret is optional; with it, the token request uses HTTP Basic client authentication. |
| `CORRELIS_OIDC_REDIRECT_URI` | Register `https://<host>/auth/callback` with the provider. |
| `CORRELIS_OIDC_SCOPES` | Default `openid`. |
| `CORRELIS_SESSION_LIFETIME_MINUTES` | Default 720 (12 hours), at most 30 days. |
| `CORRELIS_SESSION_COOKIE_SECURE` | Default `true`; set `false` only for local http development. |

Identities are never provisioned automatically. An administrator links an issuer and subject to
an existing operator, and grants stay explicit:

```bash
correlis-admin operators link-oidc --operator-id ada --issuer https://idp.example.com --subject 00u1abcd
correlis-admin operators unlink-oidc --issuer https://idp.example.com --subject 00u1abcd
correlis-admin operator-sessions list --operator-id ada
correlis-admin operator-sessions revoke --session-id <session-id>
correlis-admin operator-sessions revoke-all --operator-id ada
```

The flow:

1. `GET /auth/login?next=/path` redirects to the provider. The pending `state`, `nonce`, and PKCE
   verifier travel in an encrypted, HttpOnly cookie scoped to `/auth` that expires after ten
   minutes. `next` accepts only same-origin paths.
2. `GET /auth/callback` validates the response and ID token. It refuses unknown identities
   (`403 oidc_identity_not_linked`) and disabled operators. On success it sets an HttpOnly
   session cookie and a readable CSRF cookie (`__Host-` prefixed when secure, `SameSite=Lax`),
   then redirects to `next`.
3. Every operator route accepts the session cookie or a bearer token, and a bearer token wins
   when both are present. Cookie-authenticated `POST` and other unsafe requests must send the
   CSRF token in `X-CSRF-Token`; it is in the CSRF cookie and in `GET /auth/session`.
4. `POST /auth/logout` (with the CSRF header) revokes the session.

Sessions are stored server-side as HMAC digests, like API tokens, and always expire. Disabling an
operator ends its sessions immediately. Unlinking an identity revokes the sessions created through
it. Logins, refusals, and session authentication are recorded in `operator-auth-events`, never
with tokens or ID-token claims.

## Rate limiting

Authenticated requests are rate limited per principal with a token bucket: per operator on
operator routes, and per tenant and collector on collector routes (ingestion, readback, the
observation stream, and `/collectors/me`). Budgets belong to the principal, not the credential,
so issuing additional tokens does not raise them. A request over budget receives `429` with
`code` `rate_limited` and a `Retry-After` header in seconds. Unauthenticated requests are
rejected with `401` before any budget is consumed.

| Setting | Default |
|---|---|
| `CORRELIS_RATE_LIMIT_ENABLED` | `true` |
| `CORRELIS_OPERATOR_RATE_LIMIT_PER_MINUTE` / `_BURST` | `600` / `120` |
| `CORRELIS_COLLECTOR_RATE_LIMIT_PER_MINUTE` / `_BURST` | `1200` / `240` |

A batch ingestion request counts as one request; the batch size limit bounds its items. Buckets
live in each API process's memory, so with several API processes each enforces its own budget,
and a restart resets them.

## Collector authentication

Collectors authenticate with opaque bearer credentials formatted as `correlis_v1.<credential_id>.<secret>`. Generate a private server-held pepper before issuing credentials:

```bash
python -c 'import secrets; print(secrets.token_urlsafe(48))'
```

Set that value as `CORRELIS_CREDENTIAL_PEPPER`, run database migrations, and use the offline `correlis-admin` command to manage collectors and credentials:

```bash
make migrate
correlis-admin collectors create --tenant-id tenant-a --collector-id collector-1 --name "Outrider Production" --source outrider
correlis-admin credentials issue --tenant-id tenant-a --collector-id collector-1 --name primary
curl -H "Authorization: Bearer $CORRELIS_COLLECTOR_TOKEN" http://localhost:8080/api/v1/collectors/me
correlis-admin credentials revoke --credential-id <credential-id>
correlis-admin collectors disable --tenant-id tenant-a --collector-id collector-1
```

The credential issuance command displays the complete token exactly once; complete tokens and plaintext secrets are never stored. Credentials are tenant-scoped through their collector, multiple active credentials support rotation, and disabling a collector invalidates all associated credentials. Collectors and their credentials are created with `correlis-admin`, which shows each new token once. Tenant administrators can list collectors, revoke credentials, and disable or re-enable collectors over HTTP and in the web app's Admin tab (see [Tenant administration](#tenant-administration)).

## Operator administration

Operators are people (analysts, responders, administrators), separate from collectors. Each
operator has a global identity and gets access to a tenant only through an explicit role grant:
`viewer`, `analyst`, or `admin`. Operator tokens use the `correlis_op_v1.<credential_id>.<secret>`
format, so they are never interchangeable with collector tokens.

Manage operators offline with `correlis-admin`, using the same `CORRELIS_CREDENTIAL_PEPPER`:

```bash
correlis-admin operators create --operator-id ada --display-name "Ada Analyst"
correlis-admin operators grant --operator-id ada --tenant-id tenant-a --role viewer
correlis-admin operators show --operator-id ada
correlis-admin operator-credentials issue --operator-id ada --name laptop
correlis-admin operator-credentials revoke --credential-id <credential-id>
correlis-admin operators revoke-grant --operator-id ada --tenant-id tenant-a
correlis-admin operators disable --operator-id ada
correlis-admin operator-auth-events list --operator-id ada
```

Grants record who made them (`--granted-by`, defaulting to `correlis-admin:<os-user>`).
Operator credentials always expire: 30 days by default, and `--expires-at` may be at most 90
days ahead. The issuance command displays the complete token exactly once. Disabling an operator
invalidates all of its credentials.

An operator can check its identity and tenant grants over HTTP:

```bash
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" http://localhost:8080/api/v1/operators/me
```

Tenant-scoped operator routes live under `/api/v1/tenants/{tenant_id}/` and require a minimum
role for that tenant. A missing grant and an insufficient role both return the same `404` as a
missing resource, so tenant IDs cannot be probed; the audit log records the real reason.
Collector tokens are rejected on operator routes, and operator tokens on collector routes.

### Tenant administration

Operators with the `admin` role for a tenant manage it under
`/api/v1/tenants/{tenant_id}/admin/`, and the web app shows them an **Admin** tab.

| Route | Purpose |
| --- | --- |
| `GET /projectors` | Every registered projector with its status, last processing time, correlation and scene configuration (ruleset, policy, and whether disputed relationships are pruned), this tenant's backlog of unprocessed observations (counted up to 10,000), and this tenant's active failures |
| `GET /projector-failures?status=active\|resolved\|all` | This tenant's projector failures with their safe messages |
| `GET /grants` | Operators with access to this tenant, their role, and status |
| `PUT /grants/{operator_id}` with `{"role": "viewer\|analyst\|admin"}` | Grant an existing operator access or change its role; returns `granted`, `role_changed`, or `unchanged` |
| `DELETE /grants/{operator_id}` | Revoke the operator's access to this tenant |
| `GET /grant-events` | Audit of grant changes made here: who changed whose role, from what to what, when, and the request ID |
| `GET /collectors` | The tenant's collectors: status, last sign-in, the latest event time from the collector's source, rejected sign-ins in the last 24 hours, and each credential's state (`active`, `expired`, `revoked`) and last use. Secrets and digests are never returned |
| `POST /collectors/{collector_id}/credentials/{credential_id}/revoke` | Revoke one credential at once (`changed` or `unchanged`) |
| `POST /collectors/{collector_id}/disable`, `/enable` | Stop every credential of a collector from signing in, or allow it again |
| `GET /collector-events` | Audit of collector changes made here |

Projectors are global, but these routes never return the global ingest sequence or another
tenant's failures, which would reveal other tenants' activity. A change that would leave the
tenant without an administrator held by an enabled operator returns `409
last_tenant_administrator`; the check locks the tenant's admin grants, so two concurrent
demotions cannot both succeed. Browser requests need the session's CSRF token like other unsafe
requests. Revoking or disabling takes effect on the collector's next request; an open
observation stream closes at its next authentication recheck. Creating operators and
collectors, issuing operator or collector credentials (the token is shown once, by the CLI),
linking sign-in identities, pausing or resuming projectors, and retrying failures remain
`correlis-admin` operations.

### Attack Scene HTTP API

Operators with at least the `viewer` role for a tenant can read that tenant's persistent
Attack Scenes:

```bash
B=http://localhost:8080/api/v1/tenants/tenant-a/attack-scene-projections/1/scenes
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$B?state=confirmed&limit=50"
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$B?after_scene_id=<next_after_scene_id>"
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$B?q=web-01&disputed=false&sort=recent"
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$B?sort=recent&cursor=<next_cursor>"
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$B/<scene-id>"
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$B/<scene-id>/lineage"
```

Listing is bounded by `CORRELIS_QUERY_DEFAULT_PAGE_SIZE` and `CORRELIS_QUERY_MAX_PAGE_SIZE` and
accepts these filters, which combine:

| Parameter | Keeps scenes that |
| --- | --- |
| `state` | are in that incident state |
| `q` | have a member entity whose ID or label contains the text (case-insensitive; `%` and `_` are literal) |
| `seen_from`, `seen_to` | were active during the window (`last_seen >= seen_from`, `first_seen <= seen_to`); both need a time zone |
| `disputed=true\|false` | do or do not have a rejected or suppressed member relationship, by current reviews |
| `include_withdrawn=true` | adds withdrawn scenes, which are hidden by default |

The default `sort=scene_id` pages with `after_scene_id`. `sort=recent` orders by last activity,
newest first, and pages with the opaque `next_cursor`, which is bound to the filters it was
issued for (a cursor reused with different filters returns `422 cursor_filter_mismatch`). Lineage returns the same membership identifiers and state
transitions as `correlis-admin attack-scenes lineage`, without raw observations, evidence, or
entity attributes. Responses omit Correlis's global ingest sequence values, because the sequence
is shared across tenants and would reveal other tenants' ingestion volume; ordering derived from
it is preserved. An unknown projection version returns an empty list.

Every scene response (list, detail, and lineage) includes a `review_summary` of analyst
relationship reviews on its member edges: `disputed` (any member rejected or suppressed), the
root edge's ID, `root_review_status`, and `root_disputed`, and counts of `confirmed`, `rejected`,
`suppressed`, and `unreviewed` members. Each relationship in the lineage carries its own
`review`. Because reviews are derived from recorded actions at read time, these annotations
update immediately, without a projector run. A list page computes all of its summaries with one
membership query and one review scan. Under policy v2 the scene projector also removes disputed
edges from membership, as described below.

### Disputed relationships leave scenes (policy v2)

Scene projections registered with `correlis-root-chain/2`, the default for new registrations,
act on analyst reviews. Policy v1 projections keep annotating only. When the projector plans a
scene at an ingest sequence, it reads the reviews ingested up to that sequence; the latest
review by event time decides each edge. An edge whose review is `rejected` or `suppressed`:

- Drops out of the scene with every derivation that depends on it. Rejecting a `compromised`
  edge removes it, the `moved_laterally_to` edges it supported, and their entities and
  observations. The scene's automatic state follows: `confirmed` falls back to `observed`, and
  the transition records the review as its trigger (`analyst_review_disputed`). `contained`
  and `closed`, which analysts set, are never changed by a review.
- If it is the root `exploited` edge, or every derivation of the root rests on a disputed
  support, the scene is **withdrawn**. It keeps its last membership and state for review, gains
  `withdrawn` (`reason_code`: `root_relationship_rejected`, `root_relationship_suppressed`, or
  `root_support_disputed`, plus `withdrawn_at`), and is left out of scene lists unless
  `include_withdrawn=true`.

Confirming the edge again, or any later review that clears the dispute, restores the members
and state on the next projector run (`analyst_review_restored`) and clears the withdrawal.
Reviews take effect when the worker next runs, which is usually within seconds. Because the
projector only counts reviews already in the ingest sequence it is processing, rebuilding a
projection version reproduces the same membership, state history, and withdrawals. To adopt
pruning for an existing v1 projection, register a new scene projection version with
`--policy-version 2` and point readers at it.

### Entity and relationship HTTP API

Operators with the `viewer` role can read a tenant's projected graph:

```bash
E=http://localhost:8080/api/v1/tenants/tenant-a/entity-projections/1/entities
R=http://localhost:8080/api/v1/tenants/tenant-a/relationship-projections/1/relationships
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$E?entity_type=asset&limit=50"
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$E/asset:web-01"
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$E/asset:web-01/lineage?limit=100"
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$R?provenance=deterministic&rule_id=COR-SEQ-001"
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$R/<relationship-id>"
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$R/<relationship-id>/lineage"
```

- Entity lists filter by `entity_type` and page with `after_entity_id`. Relationship lists filter
  by `relationship_type`, `provenance`, `rule_id`, `source_entity_id`, and `target_entity_id`, and
  page with `after_relationship_id`. Both use the `next_after_*` value from the previous page and
  the same page-size settings as the other routes.
- Every relationship response includes its current analyst `review` (status, deciding action,
  time, and operator). A list page computes reviews for all of its items in one scan.
- Entity lineage returns contributing observations (with role, source, and sensor), evidence IDs,
  and identity claims. Relationship lineage returns observations, evidence IDs, and each
  deterministic derivation with its rule, reason code, supporting relationship IDs, and
  trigger/support evidence roles. Each section is capped by `limit` (at most 499), and
  `truncated` reports which sections were cut.
- Entity IDs come from collectors and may contain characters such as `:`; URL-encode them. IDs
  containing `/` cannot be addressed in a path.
- As with Attack Scenes, responses omit global ingest sequence values, and missing resources,
  other tenants, and wrong projection versions return the same `404`.

### Analyst actions on Attack Scenes

Operators with the `analyst` (or `admin`) role can record actions on a scene:

```bash
curl -X POST -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"type": "mark_contained", "reason": "Isolated web-01", "details": {"ticket": "IR-7"}}' \
  "$B/<scene-id>/actions"
```

| Action | Effect |
|---|---|
| `mark_contained` | `observed` or `confirmed` → `contained` |
| `close_scene` | `observed`, `confirmed`, or `contained` → `closed` |
| `record_containment_decision`, `request_evidence`, `assign_owner` | Recorded only; no state change |

Every action requires a non-blank `reason`. Correlis stores the reason's SHA-256 as an
`analyst_note` evidence reference, and `evidence_ids` may add up to 20 existing evidence
references from the same tenant. `details` holds up to 20 short string entries, such as a
ticket or owner.

An action is an immutable fact, not an edit. The API appends it as an `analyst_action`
observation (source `correlis.action`, actor `identity:operator:<operator-id>`) through the
normal ingest sequence and returns `202` with the scene's current state and the
`pending_state` it expects. The Attack Scene projector applies state changes when it next
runs, re-checking the rule against the state at that point, and records an
`analyst_marked_contained` or `analyst_closed` transition that names the action observation as
its trigger. Because state is derived from observations, a new projection version rebuilds the
same result. A state change that is not valid for the scene's current projected state returns
`409`; a viewer, a missing scene, and another tenant's scene all return the same `404`.

Send an `Idempotency-Key` header (1-128 characters from `A-Z a-z 0-9 . _ : -`) to make
retries safe. The key is scoped to the operator and tenant: repeating the same request returns
the original action with `replayed: true` and status `200`, even after the projector has
changed the scene's state, and reusing a key for a different request returns `409
idempotency_key_reused`. Without the header, every request records a new action.

Anyone with `viewer` access can read a scene's action history, including record-only actions
that leave no state transition:

```bash
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$B/<scene-id>/actions?limit=50"
```

Items are ordered oldest first and show the action type, time, reason, evidence IDs, details,
the acting operator's ID, display name, and role, the scene state when the action was requested,
and the expected state for state-changing actions. Pages continue with the opaque `next_cursor`,
which is bound to the tenant, projection version, and scene. History is built by scanning the
tenant's `correlis.action` observations, which is cheap at human action volumes.

### Analyst review of relationships

Analysts can confirm, reject, or suppress a relationship in a relationship projection version:

```bash
R=http://localhost:8080/api/v1/tenants/tenant-a/relationship-projections/1/relationships/<relationship-id>/actions
curl -X POST -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" -H "Content-Type: application/json" \
  -H "Idempotency-Key: case-7-confirm" \
  --data '{"type": "confirm_relationship", "reason": "EDR shows the exploit"}' "$R"
curl -H "Authorization: Bearer $CORRELIS_OPERATOR_TOKEN" "$R"
```

`confirm_relationship`, `reject_relationship`, and `suppress_relationship` set the review status
to `confirmed`, `rejected`, or `suppressed`. They use the same request body, evidence, details,
`Idempotency-Key`, role (`analyst` to record, `viewer` to read), and error rules as scene actions.
Setting the status a relationship already has returns `409 relationship_action_not_applicable`.
The `GET` response contains the current `review` (status, deciding action, time, and operator)
and the paginated action history, oldest first.

A review does not change the edge itself: its observed or deterministic provenance, evidence,
and derivation lineage stay as they are. The review status is derived at read time from the
recorded actions, where the latest action wins, so it takes effect immediately without a
projector run. It applies to the same relationship ID in every relationship projection version
and survives rebuilds. Attack Scenes report reviews of their member edges (see
`review_summary` above); scene projections on policy v2 also prune disputed edges from
membership. The correlation projection is unchanged by reviews.

Collectors cannot inject actions: collector ingestion rejects `analyst_action` observations, and
the `correlis.action` source cannot be assigned to a collector.

## Authenticated observation ingestion

Collectors can submit canonical observations after authenticating with a bearer collector token. The authenticated collector principal is the trusted source for `tenant_id`, `source`, `collector_id`, and `credential_id`; observation body values for tenant and source must match that principal and cannot be overridden by headers, query parameters, or route parameters.

### Single ingestion

```bash
curl \
  -H "Authorization: Bearer $CORRELIS_COLLECTOR_TOKEN" \
  -H "Content-Type: application/json" \
  -H "X-Request-ID: demo-ingest-001" \
  --data @observation.json \
  http://localhost:8080/api/v1/observations
```

A new immutable observation returns `created` with HTTP 201. An identical complete-request retry returns HTTP 200 with `existing`. Retries are safe even when the collector leaves fields out. An omitted observation `id` is derived from the observation's content (`obs-` followed by 32 hex characters, a SHA-256 of the canonical payload without the omitted fields), so an identical resend gets the same id; two events identical in every field are stored once. An omitted evidence `id` is derived from the evidence's type, source, locator, and hash (`ev-…`). An omitted `ingest_time` or evidence `collected_at` is set on first receipt, and later resends reuse the stored value before the immutability comparison, including when two first attempts race. Values the collector does send are compared exactly, so a resend with a different explicit `ingest_time` is a conflict. A changed immutable observation or evidence payload for an existing identifier returns HTTP 409 without exposing stored payloads, hashes, tokens, digests, or pepper material.

### Batch ingestion

```bash
curl \
  -H "Authorization: Bearer $CORRELIS_COLLECTOR_TOKEN" \
  -H "Content-Type: application/json" \
  --data @observation-batch.json \
  http://localhost:8080/api/v1/observations/batch
```

Batches use `{ "observations": [...] }`, require at least one item, and are bounded by `CORRELIS_INGEST_MAX_BATCH_SIZE`. Batch prevalidation checks every tenant scope, source scope, and ontology relationship before writing any item. After prevalidation succeeds, items are persisted in input order with independent commits; per-item conflicts are reported without stopping later valid items, and retrying the complete batch is safe because identical records return `existing`. Duplicate IDs are processed in input order, so identical duplicates produce `created` then `existing`, while conflicting duplicates produce `created` then `conflict`.

Request IDs are resolved once per HTTP request from a safe `X-Request-ID` value or a generated UUID. The same ID appears in authentication audit events, ingestion response bodies, response headers, and operational logs. Ingestion requires `application/json` or `application/*+json`; `CORRELIS_INGEST_MAX_BODY_BYTES` limits request bytes independently of the item-count limit. Ingestion validates the canonical schema and core ontology and assigns each committed observation a durable ingest sequence (see below). Ingestion itself does not run projectors; entities, relationships, correlations, and Attack Scenes are built by explicit operator-run projector batches.

## Collector observation readback

Authenticated collectors can read back immutable observations through a collector-scoped API. Collector credentials are not analyst accounts: each query is restricted to the tenant and normalized source bound to the authenticated collector credential, and a collector cannot query another source in the same tenant.

Direct observation lookup:

```bash
curl \
  -H "Authorization: Bearer $CORRELIS_COLLECTOR_TOKEN" \
  -H "X-Request-ID: query-001" \
  http://localhost:8080/api/v1/observations/obs-123
```

List observations:

```bash
curl \
  -H "Authorization: Bearer $CORRELIS_COLLECTOR_TOKEN" \
  "http://localhost:8080/api/v1/observations?event_class=exposure_finding&limit=50"
```

Continue pagination:

```bash
curl \
  -H "Authorization: Bearer $CORRELIS_COLLECTOR_TOKEN" \
  "http://localhost:8080/api/v1/observations?event_class=exposure_finding&limit=50&cursor=<cursor>"
```

Evidence-reference metadata lookup:

```bash
curl \
  -H "Authorization: Bearer $CORRELIS_COLLECTOR_TOKEN" \
  http://localhost:8080/api/v1/evidence/evidence-123
```

Observation listing supports filters for event-time bounds, event class, severity, sensor ID, and an optional source parameter that must match the authenticated collector source. Pagination uses stable keyset ordering by `(event_time, observation_id)` rather than offsets, so observations sharing an event timestamp are not skipped or duplicated. Cursors are opaque continuation state and must be reused with the same filters.

Evidence is visible only through an associated observation that is visible to the collector. The evidence endpoint returns canonical evidence-reference metadata, not raw evidence bytes, and it does not fetch evidence locators. Tenant-wide reads are for operators, through the [entity and relationship](#entity-and-relationship-http-api) and [Attack Scene](#attack-scene-http-api) APIs, not this collector-scoped readback.

## Raw evidence content

An evidence reference names its source material by SHA-256. When `CORRELIS_EVIDENCE_DIR` is
set, collectors can upload those bytes and operators can download them. Without it, uploads
return `503 evidence_storage_not_configured` and evidence pages say no content is available.

```bash
curl -X PUT \
  -H "Authorization: Bearer $CORRELIS_COLLECTOR_TOKEN" \
  -H "Content-Type: application/json" \
  --data-binary @event.json \
  "http://localhost:8080/api/v1/evidence-content/$(sha256sum event.json | cut -d' ' -f1)"
```

- Content is stored per tenant, addressed by its hash. The body streams to a temporary file
  while it is hashed; bytes that do not match the SHA-256 in the path are rejected with `422`,
  and bodies over `CORRELIS_EVIDENCE_MAX_BYTES` (default 10 MiB) with `413`. A new upload returns
  `201 created`; identical content already stored returns `200 existing`. Stored files are
  read-only and never overwritten.
- Uploading does not require the evidence reference to exist yet, and content uploaded by one
  tenant never satisfies another tenant's reference.
- Operators with any grant on the tenant read
  `GET /api/v1/tenants/{tenant_id}/evidence/{evidence_id}` for reference metadata plus content
  availability, size, media type, and storage time.
- `GET /api/v1/tenants/{tenant_id}/evidence/{evidence_id}/content` re-verifies the hash before
  sending anything. Raw evidence is untrusted, so it is always an `application/octet-stream`
  attachment with `nosniff`, a sandboxing Content-Security-Policy, and `no-store`; the
  `X-Correlis-Evidence-SHA256` header carries the verified hash. Stored bytes that no longer
  match their hash are never served: the request fails with `500
  evidence_content_integrity_failure` and an error is logged.
- Every successful download is recorded in `evidence_content_access_events` with the operator,
  credential, evidence ID, hash, and request ID.

`make demo` uploads each scenario event line as the content of its evidence reference when
storage is configured. The Compose `api` service stores content in the `correlis-evidence`
volume. Storage is a local filesystem; use one API process or a shared volume, and back it up
with the database.

## Durable processing order

Every committed observation receives an internal global ingest sequence. This sequence is a safe processing order for Correlis-managed consumers, not source event time. Sequence assignment is transactional with observation and evidence persistence, and Correlis serializes allocation through a singleton database row so allocation order cannot race ahead of commit order. Rolled-back writes do not become visible and do not leave durable cursor gaps. Collector APIs do not expose the global sequence, and existing observation list pagination remains event-time based. Projectors consume this durable sequence as their processing boundary.

## Projection checkpoints

Projectors consume Correlis's durable global observation sequence as versioned stream consumers. A projector identity is the composite of `projector_name` and `projector_version`, so a new version starts from checkpoint sequence `0` and can coexist with earlier versions.

Projection handlers are database-only: projection writes and checkpoint advancement commit in the same SQLAlchemy transaction. Each projector version is protected by an exclusive checkpoint row lock while a bounded batch runs. The runner captures the observation high watermark at batch start, processes sequence entries in ingest-sequence order, and does not include observations that arrive after that boundary until a later run.

When a handler raises `ProjectionHandlerError`, Correlis treats it as an expected poison observation: the item savepoint rolls back, a durable sanitized projector failure is recorded, the checkpoint remains immediately before the failed observation, and normal runs are blocked so the failed observation cannot be skipped. Unexpected ordinary application exceptions are also recorded as sanitized poison failures without storing raw exception messages. SQLAlchemy and database exceptions are infrastructure failures instead: the batch transaction rolls back, the exception propagates, no poison record is created, and handler effects and checkpoint changes are not committed. A handler that wants to classify a deterministic database condition as poison must catch the SQLAlchemy exception itself and raise `ProjectionHandlerError` with a safe code and message. Retry is explicit; failed checkpoints must match an active failure record, and inconsistent missing, resolved, tenant, observation, or sequence state halts processing with an invariant error rather than silently advancing. Pause and resume serialize through the same checkpoint row lock as runners, and concurrent registration of the same projector identity is idempotent. Projectors run through explicit `correlis-admin` batch commands or continuously through `correlis-admin worker run` (see [Projector worker](#projector-worker)).

Inspect and control projector operational state with `correlis-admin`:

```bash
correlis-admin projectors register \
  --name entity-projection \
  --version 1
```

```bash
correlis-admin projectors list
```

```bash
correlis-admin projectors pause \
  --name entity-projection \
  --version 1
```

```bash
correlis-admin projection-failures list \
  --name entity-projection \
  --version 1 \
  --status active
```

## Durable observation stream

Correlis exposes a collector-scoped live observation stream at `GET /api/v1/streams/observations` using server-sent events (`text/event-stream`). The endpoint uses the same bearer collector authentication as ingestion, and the authenticated collector principal supplies the tenant, collector ID, and source scope. Stream clients receive only observations for their own tenant and source; there is no analyst-wide or tenant-wide stream in this milestone.

By default, a connection starts at the latest committed durable observation position, so existing history is not replayed. Use `start=earliest` to replay retained observations for the collector scope and then continue tailing new observations. Reconnects can resume with either the encrypted cursor returned in event IDs/data or the standard SSE `Last-Event-ID` header. Cursor values are client-held encrypted continuation state, not raw database sequence numbers, and the raw global ingest sequence and high watermark are never exposed.

Events are emitted in deterministic durable sequence order. `observation` events contain the canonical Observation payload, while `checkpoint` events advance the cursor across global entries outside the collector's tenant/source scope. Heartbeat comments (`: keepalive`) keep idle connections active. Delivery is at least once around reconnect boundaries, so clients should tolerate duplicate observations after reconnecting from an older valid cursor.

The stream uses bounded database scans and writes events directly to the HTTP response without a background broker, queue, Redis, Kafka, or fan-out publisher. Connection limits are enforced per API process globally and per collector. Long-lived streams periodically recheck credential and collector status, closing the stream if a credential is revoked or expired, a collector is disabled, or its source changes.

Native browser `EventSource` cannot set an `Authorization` header, so collectors consume this stream with an HTTP client or `fetch()` streaming. (The web app's operator change stream, `/api/v1/tenants/{tenant_id}/events`, uses the browser session cookie instead.)

### Curl latest

```bash
curl -N \
  -H "Authorization: Bearer $CORRELIS_COLLECTOR_TOKEN" \
  -H "Accept: text/event-stream" \
  http://localhost:8080/api/v1/streams/observations
```

### Replay earliest

```bash
curl -N \
  -H "Authorization: Bearer $CORRELIS_COLLECTOR_TOKEN" \
  -H "Accept: text/event-stream" \
  "http://localhost:8080/api/v1/streams/observations?start=earliest"
```

### Resume

```bash
curl -N \
  -H "Authorization: Bearer $CORRELIS_COLLECTOR_TOKEN" \
  -H "Accept: text/event-stream" \
  -H "Last-Event-ID: $CORRELIS_STREAM_CURSOR" \
  http://localhost:8080/api/v1/streams/observations
```

### Durable observation stream hardening

The collector observation stream performs static request validation before acquiring stream capacity. Cursor text, `Last-Event-ID`, conflicting cursor sources, `start` conflicts, and tenant/source override attempts are rejected before a lease is acquired. Once capacity is acquired, preflight uses a short-lived database session to read the committed observation high watermark directly, and any preflight failure releases the lease.

Capacity cleanup is deliberately idempotent and occurs through two lifecycle paths: the stream generator releases the lease in `finally`, and the `StreamingResponse` has a background finalizer that releases the same lease after response cleanup. This covers completion, cancellation, disconnects, and response paths where iteration does not fully consume the generator.

Authorization revalidation is deadline-based and occurs before scans, before each observation, before checkpoints, and before heartbeat comments when the recheck interval has elapsed. A revoked, expired, disabled, removed, or source-reassigned collector may finish an event already being transmitted, but after revalidation detects inactivity it receives no subsequent observation or checkpoint. Bounded prefetched pages do not override this boundary.

The stream preserves direct backpressure: there is no queue, producer task, broker, fan-out cache, or background poller. The next bounded page is not scanned until the response iterator resumes through every event from the current page. Database sessions remain short-lived and are not held while waiting on a client.

Delivery remains at least once around reconnect boundaries. Stream cursors remain encrypted `ocs1.*` tokens scoped to the collector tenant, collector ID, and source, and raw global sequence values are not exposed in collector-facing payloads.

## Projector worker

`correlis-admin worker run` keeps the projector chain behind one or more Attack Scene projection
versions current. Each Attack Scene configuration pins exact entity, relationship, and correlation
versions, so the worker derives the whole chain from it:

```bash
correlis-admin worker run --attack-scene-version 1
correlis-admin worker run --attack-scene-version 1 --attack-scene-version 2 --limit 200
make worker CORRELIS_WORKER_SCENE_VERSION=1
```

Each cycle runs one bounded batch (`--limit`, default 100) of each projector in dependency order:
entity, relationship, correlation, then Attack Scene. Projectors shared by several chains run once
per cycle. The worker sleeps for `--idle-seconds` (default 2) only when a cycle processed nothing,
and stops cleanly on `SIGINT` or `SIGTERM`. `--max-cycles` bounds a run.

The worker uses the same transactional `ProjectionRunner` as the batch commands and adds no new
semantics:

- A step runs only when every upstream step in its chain reported `caught_up` in the same cycle,
  so downstream projectors never run ahead of their inputs. If an observation arrives between the
  upstream and downstream runs, the downstream batch rolls back as not ready and is retried on a
  later cycle.
- A poison failure, a blocked checkpoint, or a paused projector stops that chain's downstream
  steps. The worker never retries a failed observation: resolve it with
  `correlis-admin <projector> run --version <v> --retry-failed`, after which the worker continues.
- A projector locked by another runner, such as a concurrent batch command, is skipped for the
  cycle.
- Progress is logged per projector to stderr; halted, paused, and busy states are logged once when
  they change.

Analyst scene actions take effect when the worker's Attack Scene step reaches them, which is
usually within one idle interval.

## Persistent entity projection

Correlis includes a persistent entity projection that consumes the durable observation sequence through the existing transactional `ProjectionRunner`. Entity identity is tenant-qualified and uses the submitted entity ID within an explicit projector version. Entity type is immutable for that identity, and a conflicting type stops the projector with a durable failure instead of merging or rewriting records.

The projection stores a deterministic canonical entity key derived from entity type and submitted entity ID. First-seen and last-seen values use the source observation event time. Current label and attributes use the latest event time, with ingest sequence as a deterministic tie-breaker. Attribute snapshots are replaced completely rather than merged field by field so stale keys do not linger.

Observation lineage and evidence lineage are retained for projected entities. Ontology identity keys produce exact identity-key claims for future entity-resolution work, but those claims do not automatically merge entities. Different entity-projector versions can coexist side by side and rebuild independently. Operators run bounded batches with the commands below or let `correlis-admin worker run` keep the projection current; granted operators can read entities over HTTP.

```bash
correlis-admin entity-projection register --version 1
```

```bash
correlis-admin entity-projection run --version 1 --limit 100
```

```bash
correlis-admin entities list \
  --projection-version 1 \
  --tenant-id tenant-a
```

```bash
correlis-admin entities lineage \
  --projection-version 1 \
  --tenant-id tenant-a \
  --entity-id asset-123
```

### Persistent relationship projection

Correlis includes an operator-run, durable `relationship-projection` projector for explicit relationships already present in canonical observations. It materializes only observations where `relationship` and `object` are both present; all persisted edges are `observed`, direct-evidence relationships with no rule ID. The projector consumes the same global observation ingest sequence as other projectors through `ProjectionRunner`, is scoped by tenant and projector version, and stores source/target entity IDs and types without requiring the entity projector to be registered or caught up first.

Relationship IDs are deterministic SHA-256-derived 32-character IDs over tenant, source ID, relationship type, target ID, provenance, and rule ID (`direct` for direct observations). The shared 32-character relationship-ID algorithm is unchanged. Persistent relationship storage now accepts only `observed` and `deterministic` provenance: observed rows must not have rule identity, while deterministic rows require nonblank `rule_id` and `rule_version`. Observed edges remain unique by directed endpoints and type; deterministic edges are unique by directed endpoints, type, and rule ID, so separate deterministic rules may produce the same directed edge. Aggregation is order-independent: first/last seen and first/last ingest sequence use min/max bounds, while confidence keeps the maximum observed confidence. Observation lineage and aggregate evidence lineage are retained for inspection. No entity merging is introduced; relationships are readable over HTTP and the projector can run under `correlis-admin worker run`.

CLI examples:

```bash
correlis-admin relationship-projection register --version 1
correlis-admin relationship-projection show --version 1
correlis-admin relationship-projection run --version 1 --limit 100
correlis-admin relationship-projection run --version 1 --limit 100 --retry-failed
correlis-admin relationships list --projection-version 1 --tenant-id tenant-a
correlis-admin relationships list --projection-version 1 --tenant-id tenant-a --provenance observed
correlis-admin relationships list --projection-version 1 --tenant-id tenant-a --provenance deterministic --rule-id <rule-id>
correlis-admin relationships show --projection-version 1 --tenant-id tenant-a --relationship-id <id>
correlis-admin relationships lineage --projection-version 1 --tenant-id tenant-a --relationship-id <id>
```

### Correlation projector configuration

Correlis includes an operator-controlled `correlation-projection` projector that executes the built-in pure `COR-SEQ-001` evaluator through `ProjectionRunner`. Correlation projection must be registered with the specialized CLI so the checkpoint and durable configuration are created atomically:

```bash
correlis-admin correlation-projection register \
  --version 1 \
  --relationship-projection-version 1 \
  --ruleset-name correlis-sequence \
  --ruleset-version 1
correlis-admin correlation-projection show --version 1
correlis-admin correlation-projection rules --version 1
```

Operators run the configured relationship projection first, then run one bounded correlation batch:

```bash
correlis-admin relationship-projection run \
  --version 1 \
  --limit 100

correlis-admin correlation-projection run \
  --version 1 \
  --limit 100
```

Correlation rulesets are resolved by immutable ruleset name and version. `correlis-sequence/1` contains only `COR-SEQ-001`, `correlis-sequence/2` contains `COR-SEQ-001` followed by `COR-SEQ-002`, `correlis-sequence/3` adds `COR-SEQ-003` after those rules, and `correlis-sequence/4` runs [outcome-aware versions](#outcome-aware-rules) of all three. The stored correlation configuration is authoritative: the rules and run commands load the configured relationship graph version, resolve the exact stored ruleset identity, and verify the stored ruleset manifest and hash before executing. Stored configurations never automatically upgrade; new rules require a new ruleset version, and operators can register a new correlation projection version with a new relationship graph version for that ruleset. The relationship projection checkpoint must already be caught up through each trigger ingest sequence; correlation does not run, wait for, or repair the relationship projector automatically.

`correlis-sequence/1` executes only `COR-SEQ-001` (`Exploit against known vulnerability`) through the durable correlation projector. It derives deterministic `exploited` relationships from exploit attempts against entities with prior observed `has_vulnerability` support in the configured relationship graph. Historical support is bounded by durable ingest sequence, not event time or aggregate latest relationship state, so future relationship state cannot affect an earlier trigger. `correlis-sequence/2` executes `COR-SEQ-001` and then `COR-SEQ-002` in immutable manifest evaluation order, producing the durable chain from `has_vulnerability`, to deterministic `exploited`, to deterministic `compromised`. `correlis-sequence/3` executes all three rules and derives deterministic `moved_laterally_to` relationships for authentication from a previously compromised source. `COR-SEQ-002` and `COR-SEQ-003` use strict ingest-sequence-bounded relationship lineage, including observed or deterministic support of the required type. New rulesets require separate correlation projection versions and separate relationship projection versions; stored configurations never automatically upgrade. The projector persists deterministic relationship output, trigger observation lineage, aggregate evidence, derivation records, supporting relationship IDs, and trigger/support evidence roles atomically with correlation checkpoint advancement for every candidate returned by the configured immutable ruleset. Correlis has no queue, public correlation API, dynamic rule loading, or AI rule generation; correlation runs as explicit batches or under `correlis-admin worker run`.

### Correlation derivation lineage storage

Migration `0009_correlation_lineage` adds durable read-side lineage tables for deterministic relationship derivations. `relationship_derivations` records the tenant, relationship projection version, derived relationship ID, trigger observation ID, trigger ingest sequence, correlation projection version, rule identity, confidence, reason code, and timestamps. `relationship_derivation_supports` stores only supporting relationship identities in the same tenant and relationship projection version, and `relationship_derivation_evidence` stores evidence IDs with `trigger` or `support` roles only.

The correlation projection handler writes this lineage for every configured deterministic rule in the same transaction as relationship output and checkpoint advancement.

## Correlation sequence rules

`correlis-store` includes a pure `COR-SEQ-003` evaluator for authentication from a previously compromised source entity to another entity. The evaluator derives a `moved_laterally_to` candidate only when historical `compromised` support existed before the authentication trigger, using durable ingest sequence lineage rather than event time.

The evaluator remains side-effect free. Durable writes occur only when an operator explicitly configures a separate correlation projection and relationship graph for `correlis-sequence/3`. Versions 1 and 2 remain immutable and continue executing exactly their original rules.

### Outcome-aware rules

Observations can carry an optional `outcome`: `attempted`, `blocked`, `succeeded`, or `unknown`.
`correlis-sequence/4` runs version `2` of the three rules, which derive a relationship only from
a trigger reported as `succeeded`. An observation without an outcome is treated as an attempt.
Rulesets 1 to 3 ignore outcomes and are unchanged.

Existing projections never switch by themselves. To adopt ruleset 4, register a new projection
chain beside the current one; it replays every stored observation:

```bash
correlis-admin entity-projection register --version 2
correlis-admin relationship-projection register --version 2
correlis-admin correlation-projection register \
  --version 2 --relationship-projection-version 2 --ruleset-version 4
correlis-admin attack-scene-projection register \
  --version 2 --entity-projection-version 2 \
  --relationship-projection-version 2 --correlation-projection-version 2
correlis-admin worker run --attack-scene-version 1 --attack-scene-version 2
```

Observations stored without an outcome derive nothing under ruleset 4, so scenes built from them
appear only in the older version. Have collectors send outcomes before you rely on the new one.

The web app always shows projection version `1`, so scenes in a version `2` chain are readable
through the operator API only. A new deployment that wants ruleset 4 in the web app should
register its first chain as version `1` with `--ruleset-version 4`.

## Attack Scenes

### Attack Scene projection configuration

`attack-scene-projection` is a reserved, configured projector. Each version binds exact
entity, relationship, and correlation projection versions to an immutable built-in
policy: `correlis-root-chain/2` by default, or `correlis-root-chain/1` with
`--policy-version 1`. For `correlis-sequence/4` the default is `correlis-root-chain/3`, which is
v2 for that ruleset's rule versions; registering a policy that does not recognize the ruleset is
refused. Policy v2 is v1 plus pruning of analyst-disputed relationships (see
"Disputed relationships leave scenes"); all manifests are pinned by SHA-256. Policy v1 gives a scene the deterministic identity of
its deterministic `COR-SEQ-001` `exploited` root. `COR-SEQ-002` compromise and
`COR-SEQ-003` lateral-movement relationships join rooted scenes only through immutable
derivation lineage; lineage may place one relationship in several roots without merging
those scenes. Exploit establishes `observed`, compromise establishes `confirmed`, and
lateral movement remains `confirmed`; `contained` and `closed` are never automatic.

Register a configured version with the specialized CLI so the checkpoint and
configuration are created atomically, then inspect it:

```bash
correlis-admin attack-scene-projection register \
  --version 1 \
  --entity-projection-version 1 \
  --relationship-projection-version 1 \
  --correlation-projection-version 1
correlis-admin attack-scene-projection show --version 1
correlis-admin attack-scene-projection policy --version 1
```

The `run` command executes one bounded batch using only stored component versions and policy configuration; it never starts upstream projectors automatically.

### Read-only Attack Scene membership planning

Attack Scene membership can be planned as a read-only snapshot bounded by durable ingest
sequence. Under `correlis-root-chain/1`, deterministic `COR-SEQ-001` relationships are
independent roots; direct derivation supports provide context, while `COR-SEQ-002` and
`COR-SEQ-003` descendants join only through immutable derivation-support lineage. Shared
descendants may belong to multiple scenes without merging roots. Entities come only from
member endpoints and observations only from relationship-observation lineage. State advances
deterministically from observed to confirmed. Planning writes no scene rows and uses no AI,
heuristic clustering, or event-time windows.

### Durable Attack Scene storage

Attack Scene persistence is versioned and tenant-scoped. The operator-controlled projector consumes the read-only, sequence-bounded membership planner and writes scenes, graph membership, observation lineage, and automatic state transitions atomically with checkpoint advancement. Deterministic `COR-SEQ-001` relationships are separate roots whose immutable support lineage supplies vulnerability context; shared descendants can belong to multiple rooted scenes without merging them. `COR-SEQ-002` advances a scene to `confirmed`, while `COR-SEQ-003` extends its graph without another automatic transition. Automatic projection never produces or regresses `contained` or `closed` (only analyst actions do), and preserves existing operator-facing title, summary, and uncertainty. Granted operators read scenes through the tenant-scoped HTTP API, and no AI or heuristic clustering determines scene truth. The existing `SceneBuilder` remains an in-memory demo/compatibility path.

Run the upstream entity, relationship, and correlation projections first, then
execute one bounded batch explicitly:

```bash
correlis-admin attack-scene-projection run \
  --version 1 \
  --limit 100
```

### Read-only Attack Scene administration

Operators with direct access to the Correlis database environment can inspect persistent
Attack Scenes through the admin CLI. Every read requires explicit tenant and projection
version scopes, and listing uses deterministic `scene_id` keyset pagination. Detail and
lineage reads are read-only and do not run projectors or advance checkpoints:

```bash
correlis-admin attack-scenes list \
  --projection-version 1 \
  --tenant-id tenant-a

correlis-admin attack-scenes show \
  --projection-version 1 \
  --tenant-id tenant-a \
  --scene-id scene:<relationship-id>

correlis-admin attack-scenes lineage \
  --projection-version 1 \
  --tenant-id tenant-a \
  --scene-id scene:<relationship-id>
```

Scene lineage returns only durable scene membership and state transitions; it does not
expand raw observation payloads, evidence, entity attributes, credentials, or correlation
manifests. Relationship and entity details remain available through their existing admin
commands. Over HTTP, the same reads are available to operators with a tenant grant (see
[Attack Scene HTTP API](#attack-scene-http-api)); collector credentials never authorize them.
