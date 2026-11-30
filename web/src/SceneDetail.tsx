import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type Role, type SceneAction, type SceneLineage, type SceneState } from "./api";
import { formatTime, label } from "./format";
import { newIdempotencyKey } from "./idempotency";
import { changed, LiveIndicator, SCENE_DETAIL_REFRESH_MS, type TenantEvent, useLive, useLiveRefresh } from "./live";
import { href } from "./router";
import { SceneGraph } from "./SceneGraph";
import { SceneTimeline } from "./SceneTimeline";

const CAN_CONTAIN: SceneState[] = ["observed", "confirmed"];
const CAN_CLOSE: SceneState[] = ["observed", "confirmed", "contained"];

function ActionForm({
  state,
  onSubmit,
}: {
  state: SceneState;
  onSubmit: (type: string, reason: string) => Promise<void>;
}) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (type: string) => {
    setBusy(true);
    try {
      await onSubmit(type, reason.trim());
      setReason("");
    } finally {
      setBusy(false);
    }
  };
  const disabled = busy || reason.trim().length === 0;
  return (
    <div className="panel">
      <h3>Analyst actions</h3>
      <label htmlFor="action-reason">Reason (required)</label>
      <textarea
        id="action-reason"
        value={reason}
        maxLength={4096}
        onChange={(e) => setReason(e.target.value)}
        placeholder="Why is this action justified?"
      />
      <div className="actions">
        <button type="button" disabled={disabled || !CAN_CONTAIN.includes(state)} onClick={() => void submit("mark_contained")}>
          Mark contained
        </button>
        <button type="button" disabled={disabled || !CAN_CLOSE.includes(state)} onClick={() => void submit("close_scene")}>
          Close scene
        </button>
        <button type="button" disabled={disabled} onClick={() => void submit("request_evidence")}>
          Request evidence
        </button>
      </div>
    </div>
  );
}

export function SceneDetail({
  tenant,
  version,
  sceneId,
  role,
}: {
  tenant: string;
  version: string;
  sceneId: string;
  role: Role | undefined;
}) {
  const [lineage, setLineage] = useState<SceneLineage | null>(null);
  const [actions, setActions] = useState<SceneAction[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [live, setLive] = useLive();
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const [refreshFailed, setRefreshFailed] = useState(false);

  const load = useCallback(
    async (background = false) => {
      if (!background) setError(null);
      try {
        const [l, a] = await Promise.all([
          api.lineage(tenant, version, sceneId),
          api.actions(tenant, version, sceneId),
        ]);
        setLineage((current) => (changed(current, l) ? l : current));
        setActions((current) => (changed(current, a.items) ? a.items : current));
        setUpdatedAt(Date.now());
        setRefreshFailed(false);
      } catch (err) {
        if (background) setRefreshFailed(true);
        else setError(err instanceof ApiError && err.status === 404 ? "Scene not found." : "Could not load the scene.");
      }
    },
    [tenant, version, sceneId],
  );

  useEffect(() => {
    void load();
  }, [load]);

  const background = useCallback(() => load(true), [load]);
  const memberIds = new Set(lineage?.relationships.map((r) => r.relationship_id) ?? []);
  const relevant = (e: TenantEvent) =>
    (e.type === "scenes_changed" && e.scenes.some((s) => s.scene_id === sceneId && s.projection_version === version)) ||
    (e.type === "actions_recorded" &&
      e.actions.some(
        (a) =>
          (a.target_type === "attack_scene" && a.target_id === sceneId) ||
          (a.target_type === "relationship" && memberIds.has(a.target_id)),
      ));
  const stream = useLiveRefresh({
    tenant,
    refresh: background,
    intervalMs: SCENE_DETAIL_REFRESH_MS,
    enabled: live && error === null,
    relevant,
  });

  const record = async (type: string, reason: string) => {
    setNotice(null);
    try {
      const result = await api.recordAction(tenant, version, sceneId, { type, reason }, newIdempotencyKey());
      await load();
      setNotice(
        result.pending_state
          ? `Recorded. The scene becomes ${label(result.pending_state)} when the projector next runs.`
          : "Recorded.",
      );
    } catch (err) {
      setNotice(err instanceof ApiError ? `Not recorded: ${err.message}` : "Not recorded.");
    }
  };

  if (error) return <p role="alert" className="error">{error}</p>;
  if (!lineage) return <p className="muted">Loading…</p>;
  const { scene } = lineage;
  const review = scene.review_summary;
  const canAct = role === "analyst" || role === "admin";
  const entityLabels = new Map(lineage.entities.map((e) => [e.entity_id, e.label]));
  const entityName = (id: string) => entityLabels.get(id) || id;

  return (
    <section>
      <div className="toolbar">
        <a href={href({ name: "scenes", tenant })}>← All scenes</a>
        <LiveIndicator live={live} onToggle={setLive} updatedAt={updatedAt} failed={refreshFailed} stream={stream} />
      </div>
      <h2>{scene.title}</h2>
      <p>
        <span className={`badge state-${scene.state}`}>{label(scene.state)}</span>{" "}
        {review.disputed && <span className="badge disputed">disputed</span>}{" "}
        {scene.withdrawn && <span className="badge withdrawn">withdrawn</span>}{" "}
        <span className="muted">
          {formatTime(scene.first_seen)} → {formatTime(scene.last_seen)}
        </span>
      </p>
      {scene.withdrawn && (
        <p role="note" className="notice withdrawn-note">
          Withdrawn {formatTime(scene.withdrawn.withdrawn_at)}: {label(scene.withdrawn.reason_code)}. Analysts disputed
          the relationships this scene rests on, so it is hidden from the scene list and shows its last membership. It
          returns if those reviews change.
        </p>
      )}
      {scene.summary && <p>{scene.summary}</p>}

      <div className="panel">
        <h3>Attack graph</h3>
        <SceneGraph tenant={tenant} lineage={lineage} />
      </div>
      <div className="panel">
        <h3>Timeline</h3>
        <SceneTimeline lineage={lineage} />
      </div>

      <div className="grid">
        <div className="panel">
          <h3>Analyst review</h3>
          <p>
            Root edge: <span className={`badge review-${review.root_review_status ?? "unreviewed"}`}>
              {label(review.root_review_status ?? "unreviewed")}
            </span>
          </p>
          <p className="muted">
            {review.relationship_count} relationships · {review.confirmed} confirmed · {review.rejected} rejected ·{" "}
            {review.suppressed} suppressed · {review.unreviewed} unreviewed
          </p>
        </div>
        <div className="panel">
          <h3>State history</h3>
          <ol>
            {lineage.state_transitions.map((t) => (
              <li key={`${t.trigger_observation_id}-${t.to_state}`}>
                {label(t.from_state)} → <strong>{label(t.to_state)}</strong>{" "}
                <span className="muted">
                  ({label(t.reason_code)}
                  {t.trigger?.kind === "analyst_action" && t.trigger.actor_display_name
                    ? `, by ${t.trigger.actor_display_name}`
                    : ""}
                  {t.trigger ? `, ${formatTime(t.trigger.occurred_at)}` : ""})
                </span>
              </li>
            ))}
          </ol>
        </div>
      </div>

      {canAct && <ActionForm state={scene.state} onSubmit={record} />}
      {notice && <p role="status" className="notice">{notice}</p>}

      <div className="grid">
        <div className="panel">
          <h3>Relationships</h3>
          <ul>
            {lineage.relationships.map((r) => (
              <li key={r.relationship_id}>
                <a
                  href={href({ name: "relationship", tenant, relationshipId: r.relationship_id })}
                  title={r.relationship_id}
                >
                  {r.relationship_type ? label(r.relationship_type) : <code>{r.relationship_id}</code>}
                </a>
                {r.source_entity_id && r.target_entity_id && (
                  <span className="muted">
                    {" "}
                    {entityName(r.source_entity_id)} → {entityName(r.target_entity_id)}
                  </span>
                )}{" "}
                <span className={`badge review-${r.review.status}`}>{label(r.review.status)}</span>
              </li>
            ))}
          </ul>
        </div>
        <div className="panel">
          <h3>Entities</h3>
          <ul>
            {lineage.entities.map((e) => (
              <li key={e.entity_id}>
                <a href={href({ name: "entity", tenant, entityId: e.entity_id })}>
                  {e.label || <code>{e.entity_id}</code>}
                </a>
                {e.label && (
                  <span className="muted">
                    {" "}
                    <code>{e.entity_id}</code>
                  </span>
                )}
              </li>
            ))}
          </ul>
        </div>
        <div className="panel">
          <h3>Observations</h3>
          <ul>
            {lineage.observations.map((o) => (
              <li key={o.observation_id}>
                <code>{o.observation_id}</code> <span className="muted">{formatTime(o.event_time)}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      <div className="panel">
        <h3>Action history</h3>
        {actions.length === 0 ? (
          <p className="muted">No analyst actions yet.</p>
        ) : (
          <ul>
            {actions.map((a) => (
              <li key={a.id}>
                <strong>{label(a.type)}</strong> by {a.actor.display_name ?? a.actor.operator_id ?? "unknown"}{" "}
                <span className="muted">{formatTime(a.occurred_at)}</span>
                {a.reason && <div className="reason">{a.reason}</div>}
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
