// Typed client for the Correlis operator API. Requests use the browser session
// cookie (same origin); unsafe requests also send the session's CSRF token.

export type Role = "viewer" | "analyst" | "admin";
export type SceneState = "potential" | "observed" | "confirmed" | "contained" | "closed";
export type ReviewStatus = "unreviewed" | "confirmed" | "rejected" | "suppressed";

export interface SessionInfo {
  operator_id: string;
  display_name: string;
  authentication: "session" | "bearer";
  csrf_token: string | null;
  expires_at: string | null;
}

export interface Me {
  operator_id: string;
  display_name: string;
  tenants: { tenant_id: string; role: Role }[];
}

export interface ReviewSummary {
  disputed: boolean;
  root_relationship_id: string | null;
  root_review_status: ReviewStatus | null;
  root_disputed: boolean;
  relationship_count: number;
  confirmed: number;
  rejected: number;
  suppressed: number;
  unreviewed: number;
}

export interface Scene {
  scene_id: string;
  projection_version: string;
  title: string;
  state: SceneState;
  first_seen: string;
  last_seen: string;
  summary: string | null;
  uncertainty: string[];
  updated_at: string;
  review_summary: ReviewSummary;
  /** Set when analysts disputed the scene's root or every derivation of it. */
  withdrawn?: { reason_code: string; withdrawn_at: string } | null;
}

export interface ScenePage {
  items: Scene[];
  page: {
    limit: number;
    returned: number;
    has_more: boolean;
    next_after_scene_id: string | null;
    next_cursor?: string | null;
  };
}

export interface RelationshipReview {
  status: ReviewStatus;
  action_id: string | null;
  reviewed_at: string | null;
  operator_id: string | null;
}

export interface SceneEntity {
  entity_id: string;
  first_seen: string;
  last_seen: string;
  entity_type?: string | null;
  label?: string | null;
}

export interface SceneRelationship {
  relationship_id: string;
  first_seen: string;
  last_seen: string;
  review: RelationshipReview;
  relationship_type?: string | null;
  provenance?: string | null;
  rule_id?: string | null;
  source_entity_id?: string | null;
  target_entity_id?: string | null;
}

export interface SceneLineage {
  scene: Scene;
  entities: SceneEntity[];
  relationships: SceneRelationship[];
  observations: { observation_id: string; event_time: string }[];
  state_transitions: {
    trigger_observation_id: string;
    from_state: SceneState;
    to_state: SceneState;
    reason_code: string;
    created_at: string;
    /** What caused the change; an analyst_action trigger is not a scene observation. */
    trigger?: {
      kind: "observation" | "analyst_action";
      occurred_at: string;
      action_type: string | null;
      actor_display_name: string | null;
      target_type: string | null;
      target_id: string | null;
    } | null;
  }[];
}

export interface SceneAction {
  id: string;
  type: string;
  occurred_at: string;
  actor: { operator_id: string | null; display_name: string | null; role: string | null };
  reason: string | null;
  details: Record<string, string>;
  expected_state: SceneState | null;
}

export interface SceneActionPage {
  items: SceneAction[];
  page: { has_more: boolean; next_cursor: string | null };
}

export interface RecordedAction {
  action: { id: string; type: string };
  scene_state: SceneState;
  pending_state: SceneState | null;
  replayed: boolean;
}

export interface Relationship {
  relationship_id: string;
  projection_version: string;
  relationship_type: string;
  provenance: string;
  rule_id: string | null;
  rule_version: string | null;
  source_entity_id: string;
  source_entity_type: string;
  target_entity_id: string;
  target_entity_type: string;
  confidence: number;
  first_seen: string;
  last_seen: string;
  review: RelationshipReview;
}

export interface RelationshipPage {
  items: Relationship[];
  page: { has_more: boolean; next_after_relationship_id: string | null };
}

export interface RelationshipLineage {
  relationship: Relationship;
  observations: { observation_id: string; event_time: string; source: string; sensor_id: string }[];
  evidence: { evidence_id: string; first_seen: string; last_seen: string }[];
  derivations: {
    trigger_observation_id: string;
    rule_id: string;
    rule_version: string;
    reason_code: string;
    confidence: number;
    support_relationship_ids: string[];
    evidence: { evidence_id: string; role: string }[];
  }[];
  truncated: { observations: boolean; evidence: boolean };
}

export interface RelationshipActionHistory {
  review: RelationshipReview;
  items: {
    id: string;
    type: string;
    occurred_at: string;
    actor: { operator_id: string | null; display_name: string | null; role: string | null };
    reason: string | null;
  }[];
}

export interface Entity {
  entity_id: string;
  entity_type: string;
  label: string;
  attributes: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export interface EntityLineage {
  entity: Entity;
  observations: { observation_id: string; role: string; event_time: string; source: string; sensor_id: string }[];
  evidence: { evidence_id: string }[];
  identity_claims: { identity_key_name: string; value: Record<string, unknown> }[];
  truncated: { observations: boolean; evidence: boolean; identity_claims: boolean };
}

export interface EvidenceDetail {
  tenant_id: string;
  evidence_id: string;
  type: string;
  source: string;
  locator: string;
  sha256: string;
  collected_at: string;
  metadata: Record<string, unknown>;
  content: { available: boolean; size_bytes: number | null; media_type: string | null; stored_at: string | null };
}

export interface ProjectorStatus {
  name: string;
  version: string;
  status: string;
  last_processed_at: string | null;
  updated_at: string;
  tenant_backlog: number;
  tenant_backlog_capped: boolean;
  tenant_active_failures: number;
  config: Record<string, string | boolean> | null;
}

export interface ProjectorFailure {
  projector_name: string;
  projector_version: string;
  observation_id: string;
  status: string;
  attempt_count: number;
  error_code: string;
  error_type: string;
  safe_message: string;
  first_failed_at: string;
  last_failed_at: string;
  resolved_at: string | null;
}

export interface TenantGrant {
  operator_id: string;
  display_name: string;
  operator_status: string;
  role: Role;
  granted_by: string;
  granted_at: string;
  updated_at: string;
}

export interface GrantEvent {
  event_id: string;
  operator_id: string;
  action: "granted" | "role_changed" | "revoked";
  from_role: Role | null;
  to_role: Role | null;
  actor_operator_id: string;
  request_id: string | null;
  occurred_at: string;
}

export interface CollectorCredential {
  credential_id: string;
  name: string;
  state: "active" | "expired" | "revoked";
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
}

export interface TenantCollector {
  collector_id: string;
  name: string;
  source: string;
  status: "enabled" | "disabled";
  created_at: string;
  disabled_at: string | null;
  last_authenticated_at: string | null;
  latest_event_time: string | null;
  auth_failures_24h: number;
  credentials: CollectorCredential[];
}

export interface CollectorEvent {
  event_id: string;
  collector_id: string;
  credential_id: string | null;
  action: "credential_revoked" | "collector_disabled" | "collector_enabled";
  actor_operator_id: string;
  request_id: string | null;
  occurred_at: string;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

let csrfToken: string | null = null;

async function request<T>(path: string, init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}): Promise<T> {
  const method = init.method ?? "GET";
  const headers: Record<string, string> = { Accept: "application/json", ...init.headers };
  if (method !== "GET" && method !== "HEAD") {
    if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
    if (init.body !== undefined) headers["Content-Type"] = "application/json";
  }
  const response = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  });
  if (response.status === 204) return undefined as T;
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = data?.detail;
    const code = typeof detail?.code === "string" ? detail.code : `http_${response.status}`;
    const message = typeof detail?.message === "string" ? detail.message : response.statusText;
    throw new ApiError(response.status, code, message);
  }
  return data as T;
}

const scenesBase = (tenant: string, version: string) =>
  `/api/v1/tenants/${encodeURIComponent(tenant)}/attack-scene-projections/${encodeURIComponent(version)}/scenes`;

const relationshipsBase = (tenant: string, version: string) =>
  `/api/v1/tenants/${encodeURIComponent(tenant)}/relationship-projections/${encodeURIComponent(version)}/relationships`;

const entitiesBase = (tenant: string, version: string) =>
  `/api/v1/tenants/${encodeURIComponent(tenant)}/entity-projections/${encodeURIComponent(version)}/entities`;

export const api = {
  async session(): Promise<SessionInfo> {
    const session = await request<SessionInfo>("/auth/session");
    csrfToken = session.csrf_token;
    return session;
  },
  me: () => request<Me>("/api/v1/operators/me"),
  logout: () => request<void>("/auth/logout", { method: "POST" }),
  scenes(
    tenant: string,
    version: string,
    options: {
      after?: string | null;
      cursor?: string | null;
      state?: string;
      includeWithdrawn?: boolean;
      q?: string;
      seenFrom?: string;
      seenTo?: string;
      disputed?: boolean;
      sort?: "recent" | "scene_id";
    } = {},
  ) {
    const query = new URLSearchParams();
    if (options.after) query.set("after_scene_id", options.after);
    if (options.cursor) query.set("cursor", options.cursor);
    if (options.state) query.set("state", options.state);
    if (options.includeWithdrawn) query.set("include_withdrawn", "true");
    if (options.q) query.set("q", options.q);
    if (options.seenFrom) query.set("seen_from", options.seenFrom);
    if (options.seenTo) query.set("seen_to", options.seenTo);
    if (options.disputed !== undefined) query.set("disputed", String(options.disputed));
    if (options.sort) query.set("sort", options.sort);
    const suffix = query.size ? `?${query}` : "";
    return request<ScenePage>(`${scenesBase(tenant, version)}${suffix}`);
  },
  lineage: (tenant: string, version: string, sceneId: string) =>
    request<SceneLineage>(`${scenesBase(tenant, version)}/${encodeURIComponent(sceneId)}/lineage`),
  actions: (tenant: string, version: string, sceneId: string) =>
    request<SceneActionPage>(`${scenesBase(tenant, version)}/${encodeURIComponent(sceneId)}/actions?limit=100`),
  recordAction(
    tenant: string,
    version: string,
    sceneId: string,
    body: { type: string; reason: string },
    idempotencyKey: string,
  ) {
    return request<RecordedAction>(`${scenesBase(tenant, version)}/${encodeURIComponent(sceneId)}/actions`, {
      method: "POST",
      body,
      headers: { "Idempotency-Key": idempotencyKey },
    });
  },
  relationships(
    tenant: string,
    version: string,
    options: { after?: string | null; provenance?: string; relationshipType?: string } = {},
  ) {
    const query = new URLSearchParams();
    if (options.after) query.set("after_relationship_id", options.after);
    if (options.provenance) query.set("provenance", options.provenance);
    if (options.relationshipType) query.set("relationship_type", options.relationshipType);
    const suffix = query.size ? `?${query}` : "";
    return request<RelationshipPage>(`${relationshipsBase(tenant, version)}${suffix}`);
  },
  relationshipLineage: (tenant: string, version: string, id: string) =>
    request<RelationshipLineage>(`${relationshipsBase(tenant, version)}/${encodeURIComponent(id)}/lineage`),
  relationshipActions: (tenant: string, version: string, id: string) =>
    request<RelationshipActionHistory>(`${relationshipsBase(tenant, version)}/${encodeURIComponent(id)}/actions?limit=100`),
  reviewRelationship(tenant: string, version: string, id: string, body: { type: string; reason: string }, idempotencyKey: string) {
    return request<{ review_status: ReviewStatus; expected_review_status: ReviewStatus }>(
      `${relationshipsBase(tenant, version)}/${encodeURIComponent(id)}/actions`,
      { method: "POST", body, headers: { "Idempotency-Key": idempotencyKey } },
    );
  },
  entityLineage: (tenant: string, version: string, id: string) =>
    request<EntityLineage>(`${entitiesBase(tenant, version)}/${encodeURIComponent(id)}/lineage`),
  evidence: (tenant: string, id: string) => request<EvidenceDetail>(evidenceUrl(tenant, id)),
  projectors: (tenant: string) => request<{ items: ProjectorStatus[] }>(`${adminBase(tenant)}/projectors`),
  projectorFailures: (tenant: string) =>
    request<{ items: ProjectorFailure[] }>(`${adminBase(tenant)}/projector-failures`),
  grants: (tenant: string) => request<{ items: TenantGrant[] }>(`${adminBase(tenant)}/grants`),
  grantEvents: (tenant: string) => request<{ items: GrantEvent[] }>(`${adminBase(tenant)}/grant-events`),
  setGrant: (tenant: string, operatorId: string, role: Role) =>
    request<{ change: "granted" | "role_changed" | "unchanged"; grant: TenantGrant }>(
      `${adminBase(tenant)}/grants/${encodeURIComponent(operatorId)}`,
      { method: "PUT", body: { role } },
    ),
  collectors: (tenant: string) => request<{ items: TenantCollector[] }>(`${adminBase(tenant)}/collectors`),
  collectorEvents: (tenant: string) => request<{ items: CollectorEvent[] }>(`${adminBase(tenant)}/collector-events`),
  revokeCollectorCredential: (tenant: string, collectorId: string, credentialId: string) =>
    request<{ change: "changed" | "unchanged" }>(
      `${adminBase(tenant)}/collectors/${encodeURIComponent(collectorId)}/credentials/${encodeURIComponent(credentialId)}/revoke`,
      { method: "POST" },
    ),
  setCollectorEnabled: (tenant: string, collectorId: string, enabled: boolean) =>
    request<{ change: "changed" | "unchanged" }>(
      `${adminBase(tenant)}/collectors/${encodeURIComponent(collectorId)}/${enabled ? "enable" : "disable"}`,
      { method: "POST" },
    ),
  revokeGrant: (tenant: string, operatorId: string) =>
    request<void>(`${adminBase(tenant)}/grants/${encodeURIComponent(operatorId)}`, { method: "DELETE" }),
};

const adminBase = (tenant: string) => `/api/v1/tenants/${encodeURIComponent(tenant)}/admin`;

export const evidenceUrl = (tenant: string, id: string) =>
  `/api/v1/tenants/${encodeURIComponent(tenant)}/evidence/${encodeURIComponent(id)}`;

/** Download URL; the API always serves an attachment, never inline content. */
export const evidenceContentUrl = (tenant: string, id: string) => `${evidenceUrl(tenant, id)}/content`;

export const signInUrl = (next = "/app/") => `/auth/login?next=${encodeURIComponent(next)}`;
