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
}

export interface ScenePage {
  items: Scene[];
  page: { limit: number; returned: number; has_more: boolean; next_after_scene_id: string | null };
}

export interface RelationshipReview {
  status: ReviewStatus;
  action_id: string | null;
  reviewed_at: string | null;
  operator_id: string | null;
}

export interface SceneLineage {
  scene: Scene;
  entities: { entity_id: string; first_seen: string; last_seen: string }[];
  relationships: {
    relationship_id: string;
    first_seen: string;
    last_seen: string;
    review: RelationshipReview;
  }[];
  observations: { observation_id: string; event_time: string }[];
  state_transitions: {
    trigger_observation_id: string;
    from_state: SceneState;
    to_state: SceneState;
    reason_code: string;
    created_at: string;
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

export const api = {
  async session(): Promise<SessionInfo> {
    const session = await request<SessionInfo>("/auth/session");
    csrfToken = session.csrf_token;
    return session;
  },
  me: () => request<Me>("/api/v1/operators/me"),
  logout: () => request<void>("/auth/logout", { method: "POST" }),
  scenes(tenant: string, version: string, options: { after?: string | null; state?: string } = {}) {
    const query = new URLSearchParams();
    if (options.after) query.set("after_scene_id", options.after);
    if (options.state) query.set("state", options.state);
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
};

export const signInUrl = (next = "/app/") => `/auth/login?next=${encodeURIComponent(next)}`;
