# Canonical Data Model

## Design goals

The model must preserve facts, inference, time, and evidence without requiring a
specific vendor's event format.

It is OCSF-inspired at the observation boundary, but intentionally smaller and
focused on the attack-scene use case.

## Observation

An `Observation` is an immutable normalized security fact received from a
collector or created by an attributable analyst action.

Required properties include:

- Unique observation ID.
- Tenant ID.
- Event time and ingest time.
- Source and sensor identity.
- Event class and activity.
- Severity and confidence.
- Subject and optional object entities.
- Evidence reference.

An observation may directly state a relationship when the source telemetry
supports it. For example, a process-start event can directly state that a
process `RUNS_ON` an asset.

### Outcome

`outcome` is optional and records what the source tool says came of the activity:

| Value | Meaning |
| --- | --- |
| `attempted` | It was tried; the tool does not say it worked. |
| `blocked` | It was stopped or failed, such as a blocked exploit or a rejected login. |
| `succeeded` | The tool reports that it worked. |
| `unknown` | The tool cannot tell. |

An observation without an outcome is treated as an attempt, never as a success. The canonical
model does not guess an outcome from `activity`, `severity`, or `attributes`; collectors map
their tool's own result to one of these values.

`exploited`, `compromised`, and `moved_laterally_to` state that something worked, so a direct
relationship of those types is rejected when it comes with any outcome other than `succeeded`.
Without an outcome it is still accepted, as before, and remains an explicit claim by the source.
Other relationship types are not checked: report a failed login with `targeted` or no
relationship rather than `authenticated_to`.

Outcomes affect correlation only under `correlis-sequence/4` and later (see "Correlation
projection configuration").

Compatibility: the field needs no migration. It is left out of the serialized observation when
absent, so stored payload hashes, derived `obs-` IDs, and retries of older observations are
unchanged. An outcome is part of the immutable observation: a result learned later is a new
observation with its own ID. Releases from before this field reject it on ingest and cannot
read stored observations that carry it, so rolling back past it requires the pre-upgrade backup.

## Entity

An entity is a stable identity in the operational model. Initial entity types
include:

- Asset
- Application
- Identity
- Process
- Network endpoint
- Cloud resource
- Vulnerability
- IP address
- Domain
- File
- Certificate
- Data store

Source IDs are not automatically canonical IDs. Entity resolution is a separate,
auditable function.


## Core ontology contracts

The versioned core ontology defines identity candidates for each entity type. Examples include `hostname` and cloud instance attributes for assets, principal names for identities, process GUIDs for processes, sockets for network endpoints, CVEs for vulnerabilities, and content or host-path identifiers for files. These candidates are descriptive and machine-readable inputs for a future attributable entity-resolution projection; they do not automatically merge entities and are not required on every incoming `EntityRef`.

Relationship types have explicit directed source and target constraints. For example, assets can have vulnerabilities, domains resolve to IP addresses, processes run on assets, and the attack source points toward exploited or compromised targets. Reverse edges are not inferred automatically. Future connectors must validate against the ontology rather than treating relationships as universally connectable.

Operational-action contracts define the action actor, target, evidence, attributes, and optional or required reason. Every current action requires evidence and emits an observation. Sensitive actions such as confirming, rejecting, suppressing, requesting evidence, opening remediation, and recording containment decisions require a non-blank reason; owner assignment and evidence export may omit a reason. Recording an action is separate from applying a state transition: actions become attributable analyst-action observations and never mutate relationships, incidents, or entities directly. The one consumer that applies actions today is the Attack Scene projector: `mark_contained` and `close_scene` actions on a scene (added in the core ontology without changing its version, because entity and relationship semantics are unchanged) produce `analyst_marked_contained` and `analyst_closed` rows in `attack_scene_state_transitions`, whose trigger is the action observation.

## Evidence

An evidence reference points to immutable source material and includes a SHA-256
content hash. Evidence may be:

- A raw event.
- A configuration snapshot.
- A scanner finding.
- A threat-intelligence record.
- An analyst note.
- A derived artifact.

Evidence references are locators, not permission bypasses. The API must still
authorize access to the referenced material.

Raw content, when a collector uploads it, is addressed by the reference's SHA-256 within the
tenant. The reference stays the source of truth: content is optional, and any number of
references with the same hash in one tenant share one stored copy.

## Relationship

A relationship connects two entities and carries:

- Relationship type.
- Provenance.
- Confidence.
- First-seen and last-seen time.
- Evidence references.
- Optional rule identity for deterministic storage (`rule_id` and `rule_version`).

## Provenance classes

### Observed

Directly represented by normalized source telemetry.

### Deterministic

Produced by a repeatable rule whose inputs and logic are inspectable.

### Analytic

Produced by a statistical or graph analytic method.

### AI-suggested

A model-generated hypothesis. It is not incident truth and must not silently
alter observed or confirmed state.

### Analyst-confirmed

Explicitly confirmed by an attributable analyst action.

### Analyst-rejected

Explicitly rejected by an attributable analyst action.

Persistent relationships keep their observed or deterministic provenance. Analyst
confirmation and rejection are recorded as `confirm_relationship` and
`reject_relationship` action observations (plus `suppress_relationship`), and a
relationship's review status (`unreviewed`, `confirmed`, `rejected`, `suppressed`) is
derived from the latest such action on its relationship ID.

## Attack scene

An attack scene is a time-aware projection containing:

- Entities.
- Relationships.
- Ordered observations.
- Incident state.
- Analyst-action observations.
- Summary and uncertainty.

## Incident state

### Potential

The scene contains only possible exposure, privilege, or access paths.

### Observed

Activity associated with an attack or suspicious sequence has been observed.

### Confirmed

Deterministic evidence or an analyst action confirms compromise or impact.

### Contained

Containment actions have been recorded and the relevant propagation paths are no
longer active.

### Closed

The incident has a final disposition and required evidence retention metadata.

## Invariants

1. Every observation has at least one evidence reference.
2. Every relationship has at least one evidence reference.
3. A direct relationship requires both subject and object entities.
4. Derived relationships require a rule or analytic ID.
5. AI-suggested relationships cannot become confirmed without a separate
   analyst-confirmation observation or deterministic evidence.
6. Event time and ingest time are separate.
7. Projection logic is idempotent by observation ID.

## Persistence tables

`observations` stores normalized canonical `Observation` records. Each row is tenant-qualified by `(tenant_id, observation_id)`, stores query fields such as event time, source, event class, severity, and confidence, and keeps the complete canonical observation JSON plus a deterministic SHA-256 payload hash. Reusing an observation ID is idempotent only when the canonical payload hash is identical; a different payload for the same tenant-qualified ID is an immutable-record conflict, including under concurrent writes.

`evidence_refs` stores immutable `EvidenceRef` metadata, including source, locator, content SHA-256, collection time, complete canonical evidence-reference JSON, and a deterministic SHA-256 hash of that reference metadata. Identical tenant-qualified evidence references may be shared by multiple observations, but a different payload for the same evidence ID is an immutable-record conflict. The locator is not treated as integrity proof; evidence bytes are not stored in this table.

`observation_evidence` links observations to evidence references using tenant-qualified composite keys and foreign keys. Immutable evidence-content storage is separate from these evidence-reference metadata rows.

`evidence_contents` (migration `0014_evidence_content`) has one row per stored content blob, keyed by `(tenant_id, sha256)`, with `size_bytes` (non-negative), normalized `media_type`, the uploading `collector_id`, and `stored_at`. The bytes live in the evidence content store, not the database. Rows are written once and never updated.

`evidence_content_access_events` records each operator download: `event_id`, `tenant_id`, `evidence_id`, `sha256`, `operator_id`, `credential_id`, `request_id`, and `accessed_at`, indexed by tenant and time and by tenant and evidence ID.

## Collector authentication tables

### `collectors`

Tenant-scoped operational collector registry keyed by `(tenant_id, collector_id)`. Records include the collector name, normalized source, enabled or disabled status, metadata JSON, creation and update timestamps, disabled timestamp, and last successful authentication timestamp.

### `collector_credentials`

Credential metadata keyed by `credential_id` with a composite reference to the owning collector. Multiple credentials may overlap for rotation. The table stores token version, HMAC secret digest, creation time, optional expiration, optional revocation time, and last-used time. It never stores complete tokens or plaintext secrets.

### `collector_auth_events`

Append-only operational authentication audit records for successful and rejected collector authentication. Audit identifiers may be null for malformed or unknown credentials and events store request metadata only, never authorization headers, complete tokens, plaintext secrets, digests, or request bodies. These records are operational audit data, not canonical cyber observations.

## Operator identity tables

Migration `0012_operator_identity` adds operator identity storage. Operators are a separate
principal type from collectors. `correlis-admin` manages these tables, and the API authenticates operators against them.

### `operators`

Global operator registry keyed by `operator_id`. Records include the display name, enabled or
disabled status, creation and update timestamps, disabled timestamp, and last successful
authentication timestamp. An operator belongs to no tenant; tenant access comes only from grants.

### `operator_tenant_grants`

One role per `(operator_id, tenant_id)`: `viewer`, `analyst`, or `admin`, enforced by a check
constraint. Roles are ordered, so a higher role satisfies a lower requirement. Rows record who
granted the role and when. Revoking a grant deletes the row; the audit trail lives in
`operator_auth_events` and, for changes made through the admin API, `operator_grant_events`.

### `collector_admin_events`

Append-only audit of collector changes made through the tenant admin API (migration
`0017_collector_admin_events`): `event_id`, `tenant_id`, `collector_id`, the affected
`credential_id` when one was revoked, `action` (`credential_revoked`, `collector_disabled`, or
`collector_enabled`), the acting operator and credential, the request ID, and `occurred_at`,
indexed by tenant and time.

### `operator_grant_events`

Append-only audit of grant changes made through the tenant admin API (migration
`0016_operator_grant_events`): `event_id`, `tenant_id`, the target `operator_id`, `action`
(`granted`, `role_changed`, or `revoked`), `from_role`, `to_role`, the acting operator and
credential, the request ID, and `occurred_at`, indexed by tenant and time.

### `operator_credentials`

Credential metadata keyed by `credential_id` with a reference to the owning operator. Tokens use
the `correlis_op_v1.<credential_id>.<secret>` format and a dedicated HMAC domain, so collector
and operator digests are never interchangeable. `expires_at` is mandatory: 30 days by default and
at most 90 days after issuance. The table never stores complete tokens or plaintext secrets.

### `operator_auth_events`

Append-only audit records for operator authentication (`event_kind = authentication`) and tenant
authorization (`event_kind = authorization`) decisions, including the requested tenant and
required role for authorization. Missing grants and insufficient roles are recorded with distinct
reason codes even though clients will see the same response. Like collector audit events, these
rows never contain tokens, secrets, digests, or request bodies.

### `operator_oidc_identities`

Migration `0013_operator_sessions` adds administrator-created links from an OIDC identity
(`issuer`, `subject`) to an operator, with who linked it and when. Only linked identities can sign
in; deleting a link revokes the sessions created through it.

### `operator_sessions`

Browser sessions keyed by `session_id`, referencing the operator and the OIDC identity that created
them. Rows store an HMAC digest of the session secret (never the cookie value), a mandatory
`expires_at`, an optional `revoked_at`, and `last_seen_at`.

## Ingestion data-model notes

Authenticated ingestion introduces no new persistence table. Observations and evidence references continue to be stored immutably in the existing tables. The submitted `ingest_time` is canonical normalized-observation data and participates in immutable observation identity, while `inserted_at` is the database storage timestamp assigned by the platform. Tenant and source values are authorized against the authenticated collector principal before persistence, and the stored observation copy uses that trusted principal scope.

## Collector readback query model

Collector readback does not add persistence tables or migrations. Query responses reconstruct canonical schema models from the immutable observation and evidence-reference payload JSON already stored with each record.

Observation pages are ordered by event time descending and then observation ID descending. Pagination anchors use both values so equal-time observations remain stable across retries and page boundaries.

Evidence-reference visibility is derived from `observation_evidence` associations joined to observations. A collector can see an evidence reference only through an associated observation in the collector's tenant and source; the API returns metadata only and does not retrieve raw evidence bytes or follow locators.

## Observation time and sequence fields

### Event time

The time the source says the event occurred. Event-time ordering is used for collector-facing browsing and pagination, but it is not a durable processing cursor.

### Ingest time

The canonical normalized-observation ingestion time supplied in the observation payload.

### Inserted at

The database storage timestamp assigned by Correlis persistence tables.

### Ingest sequence

A commit-safe internal processing order assigned transactionally by Correlis. The ingest sequence does not claim to reconstruct source chronology and is not exposed through collector observation, ingestion, or evidence responses.

`observation_ingest_sequence_state` stores the singleton allocator row (`singleton_id = 1`) and the committed high watermark in `last_sequence`.

`observation_ingest_entries` maps each committed observation (`tenant_id`, `observation_id`) to exactly one global `ingest_sequence`, with an insertion timestamp for storage auditing. Consumers join this table to immutable observation payloads instead of duplicating observation content.

## Projection operational state

### `projector_checkpoints`

Mutable operational state for each projector name/version. The composite primary key is `projector_name, projector_version`; `last_processed_sequence` starts at `0`, and status is `idle`, `paused`, or `failed`. A failed checkpoint records `last_failure_sequence`, which must be greater than the last processed sequence. No foreign key is used for `last_processed_sequence` because sequence `0` is a valid initial checkpoint.

Checkpoint advancement is global because projectors scan the durable global observation sequence centrally. Tenant-specific projectors must examine every global sequence entry and no-op irrelevant observations rather than skipping cursor positions.

### `projector_failures`

Retained operational history for poison observations. The composite primary key is `projector_name, projector_version, ingest_sequence`; records reference the projector checkpoint, the ingest sequence entry, and the immutable observation. Active failures block normal projector execution. Successful retry changes the failure to `resolved` and sets `resolved_at`, but the record is not deleted.

Projector failures do not mutate immutable observations, evidence, or the global ingest sequence. They contain safe operator-facing error classifications only, not observation payloads or evidence locators.

## Durable observation stream state

The durable observation stream introduces no new database table. Stream order comes from the existing `observation_ingest_entries` durable sequence. Client continuation state is held in encrypted stream cursors returned in SSE event IDs and data.

A stream cursor position is not observation event time and is not a projector checkpoint. It represents the last global durable sequence entry scanned for a collector-scoped view, including entries outside the collector's tenant/source scope. Projector checkpoints and projector failure records remain separate, and projector failures do not block observation-stream replay.

## Persistent entity projection tables

`entities` stores versioned, tenant-qualified projected entity state. Entity identity is `projection_version`, `tenant_id`, and submitted `entity_id`. The canonical entity key is a deterministic hash of entity type and submitted ID; it is not an identity-key claim and does not include tenant or projection version because those are table qualifiers.

`entity_observations` stores subject/object occurrence lineage for each projected entity and joins back to immutable observations for source and sensor metadata. It does not duplicate observation payload JSON.

`entity_evidence` stores entity-to-evidence lineage with first/last event time and first/last ingest sequence. It does not duplicate evidence locators, payloads, or raw bytes.

`entity_identity_claims` stores exact ontology identity-key claims extracted from entity attributes. An identity-key claim is a retained value candidate for future entity resolution. Entity resolution is not performed by this projection: shared claims across tenants, versions, or entity IDs do not merge entities and do not enforce cross-entity uniqueness.

## Relationship projection tables

Migration `0006_relationship_projection` adds `relationships`, `relationship_observations`, and `relationship_evidence`. Rows are scoped by `projection_version` and `tenant_id` so projector versions can coexist and rebuild independently from checkpoint sequence zero.

`relationships` stores the typed operational edge: deterministic relationship ID, provenance, optional deterministic `rule_id` and `rule_version`, relationship type, source/target entity IDs, source/target entity types, ontology name/version, confidence, first/last seen times, first/last ingest sequences, and create/update timestamps. Identity uses tenant, source ID, relationship type, target ID, provenance, and optional rule ID; direct observed observations use `direct`, and the shared 32-character relationship-ID algorithm remains unchanged. Persistent storage currently allows exactly observed and deterministic provenance. Observed rows must have no rule identity. Deterministic rows must have nonblank rule ID and rule version. Observed edges are unique by directed endpoints and type; deterministic edges are unique by directed endpoints, type, and rule ID, allowing separate deterministic rules to produce the same directed edge. Aggregation keeps min/max event-time and sequence bounds and the maximum observed confidence.

`relationship_observations` stores one idempotent lineage row per relationship and source observation. `relationship_evidence` stores aggregate evidence lineage by evidence ID, not raw evidence bytes or fetched locators. Relationship inspection supports provenance and rule-ID filtering. Migration `0007_deterministic_relationships` adds deterministic relationship storage; deterministic rows are written only by the correlation projector. Downgrading from `0007` removes deterministic relationship rows and lineage, restores the observed-only schema, and preserves observed rows and observed lineage.

## Correlation projection configuration

`correlation_projection_configs` stores durable configuration for the reserved `correlation-projection` projector. The table is keyed by `(projector_name, projection_version)` and references the matching projector checkpoint, so every stored configuration has a checkpoint. It also references `(relationship_projector_name, relationship_projection_version)` in `projector_checkpoints`, requiring the source `relationship-projection` graph version to exist before correlation configuration can be registered.

The configuration records the ruleset name and version, the immutable rule manifest JSON, its SHA-256 hash, and ontology metadata. Built-in rulesets are immutable: `correlis-sequence/1` contains `COR-SEQ-001`, `correlis-sequence/2` adds `COR-SEQ-002`, `correlis-sequence/3` adds `COR-SEQ-003`, in evaluation order. `correlis-sequence/4` contains version `2` of the same three rules, which derive only from a trigger observation whose `outcome` is `succeeded`; versions 1 to 3 ignore outcomes. Each stored configuration binds exactly one ruleset version and never upgrades automatically. Manifests are deterministic and contain no timestamps, source code, environment values, executable content, or generated AI output. The configuration table itself stores no relationships, lineage, or scenes; the correlation projector writes those.

## Correlation derivation lineage

Migration `0009_correlation_lineage` introduces three tables for deterministic relationship provenance while preserving existing relationship, observation, evidence, correlation configuration, checkpoint, and sequence data on downgrade.

* `relationship_derivations` is keyed by `(relationship_projection_version, tenant_id, relationship_id, trigger_observation_id)`. It references the derived relationship, the trigger observation, the trigger ingest sequence, and the reserved `correlation-projection` configuration version. Rule IDs, rule versions, and reason codes must be nonblank, trigger sequences must be positive, and confidence is constrained to `[0, 1]`.
* `relationship_derivation_supports` is keyed by the derivation identity plus `support_relationship_id`. It references the derivation and the supporting relationship in the same tenant and relationship projection version, and forbids self-support. It intentionally does not duplicate supporting relationship details.
* `relationship_derivation_evidence` is keyed by the derivation identity plus `(evidence_id, evidence_role)`. Roles are limited to `trigger` and `support`, so the same evidence ID may appear once in each role. The table references `evidence_refs` but stores no locators, metadata, raw evidence, or observation payloads.

Relationship lineage reads now include immutable derivation, support, and evidence-role collections scoped by relationship projection version, tenant, and relationship ID. Observed relationships without derivations return empty derivation collections. The correlation projector writes derivation, support, and evidence-role rows for every deterministic relationship it produces, in the same transaction as the relationship output and checkpoint advancement.

## Attack Scene projection configuration

Migration `0011_attack_scene_config` adds `attack_scene_projection_configs`, an immutable per-projector-version binding to exact
entity, relationship, and correlation projection versions and the stored manifest and
SHA-256 of a `correlis-root-chain` policy. Its checkpoint and configuration are registered
atomically. Multiple scene versions may read the same source graph.

Migration `0015_attack_scene_withdrawal` adds nullable `withdrawn_at` and `withdrawn_reason`
to `attack_scenes` (set together or not at all). Policy v2 projections set them when analysts
dispute a scene's root or every derivation of it, and clear them when the dispute is lifted.

A policy names the exact rule versions it recognizes. Policies v1 and v2 recognize version `1`
of the rules (`correlis-sequence/1` to `/3`); policy v3 is v2 for version `2` of the rules
(`correlis-sequence/4`). Registration picks the policy for the correlation ruleset by default and
refuses a policy that does not recognize it, because that pair could never produce a scene.

Policy v1 roots IDs in deterministic `COR-SEQ-001` `exploited` relationships;
`COR-SEQ-002` and `COR-SEQ-003` join through derivation lineage, including legitimate
membership in multiple unmerged roots. Exploit means `observed`, compromise means
`confirmed`, lateral movement remains `confirmed`, and no automatic transition reaches
`contained` or `closed`. Execution uses this stored configuration as authoritative, and no AI determines membership or state.

## Read-only Attack Scene plans

Attack Scene plans are immutable read models bounded by durable ingest sequence. A plan
contains relationship membership and bounded spans, endpoint entity membership, deduplicated
relationship-observation lineage, and deterministic observed/confirmed transitions. Roots
are `COR-SEQ-001` derivations; direct root supports add context and `COR-SEQ-002` and
`COR-SEQ-003` join through immutable support edges. Shared descendants do not merge root
scenes. The projection handler persists planner output idempotently into all five Attack Scene tables, atomically with its checkpoint. Existing operator title, summary, and uncertainty are preserved. `contained` and `closed` are never automatically produced or regressed. Operators execute a bounded batch with `correlis-admin attack-scene-projection run --version 1 --limit 100`; no public HTTP API, AI inference, or heuristic clustering participates in scene truth.

## Durable Attack Scene storage

Migration `0010_attack_scene_storage` adds `attack_scenes`, `attack_scene_entities`,
`attack_scene_relationships`, `attack_scene_observations`, and
`attack_scene_state_transitions`.

`attack_scenes` stores current, versioned, tenant-scoped aggregate state. Its entity and relationship membership tables hold foreign-key references to the canonical projected graph and intentionally contain no copied attributes, evidence, endpoints, rule data, or derivation lineage. Observation membership is ordered by `(ingest_sequence, observation_id)`; event time records source chronology but is not a processing cursor. `attack_scene_state_transitions` is append-only and records actual state changes only. The operator-controlled scene projector persists planner output atomically with checkpoint advancement; there is no grouping heuristic or AI truth/state decision. The in-memory `SceneBuilder` remains a demo/compatibility representation, while durable correlation remains authoritative.

Persistent rows can be inspected read-only with `correlis-admin attack-scenes list`,
`show`, and `lineage`. Each query is explicitly tenant- and projection-version-scoped;
listing orders by `scene_id` and uses keyset pagination. Lineage returns only scene,
entity, relationship, observation-membership, and ordered state-transition contracts. It
does not expand raw observation payloads, evidence locators or bytes, entity attributes,
credentials, or manifests; existing entity and relationship admin commands provide their
own detail surfaces. Granted operators can read the same scene, membership, and transition
data over the tenant-scoped HTTP API, which omits ingest sequence values because the sequence is
global across tenants. Collector credentials never authorize these reads.
