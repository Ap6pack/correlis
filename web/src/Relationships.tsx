import { useCallback, useEffect, useState } from "react";
import {
  api,
  ApiError,
  type Relationship,
  type RelationshipActionHistory,
  type RelationshipLineage,
  type ReviewStatus,
  type Role,
} from "./api";
import { formatTime, label } from "./format";
import { newIdempotencyKey } from "./idempotency";
import { changed, useTenantEvents } from "./live";
import { href } from "./router";

const REVIEW_ACTIONS: { type: string; label: string; status: ReviewStatus }[] = [
  { type: "confirm_relationship", label: "Confirm", status: "confirmed" },
  { type: "reject_relationship", label: "Reject", status: "rejected" },
  { type: "suppress_relationship", label: "Suppress", status: "suppressed" },
];

function EntityLink({ tenant, id }: { tenant: string; id: string }) {
  return (
    <a href={href({ name: "entity", tenant, entityId: id })}>
      <code>{id}</code>
    </a>
  );
}

export function RelationshipList({ tenant, version }: { tenant: string; version: string }) {
  const [items, setItems] = useState<Relationship[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [provenance, setProvenance] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(
    async (after: string | null) => {
      setLoading(true);
      setError(null);
      try {
        const page = await api.relationships(tenant, version, { after, provenance: provenance || undefined });
        setItems((current) => (after ? [...current, ...page.items] : page.items));
        setNext(page.page.has_more ? page.page.next_after_relationship_id : null);
      } catch (err) {
        setError(err instanceof ApiError ? err.message : "Could not load relationships.");
      } finally {
        setLoading(false);
      }
    },
    [tenant, version, provenance],
  );

  useEffect(() => {
    void load(null);
  }, [load]);

  return (
    <section>
      <div className="toolbar">
        <h2>Relationships</h2>
        <label>
          Provenance{" "}
          <select value={provenance} onChange={(e) => setProvenance(e.target.value)} aria-label="Filter by provenance">
            <option value="">all</option>
            <option value="observed">observed</option>
            <option value="deterministic">deterministic</option>
          </select>
        </label>
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      {!loading && !error && items.length === 0 && <p className="muted">No relationships yet.</p>}
      {items.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Source</th>
              <th>Relationship</th>
              <th>Target</th>
              <th>Provenance</th>
              <th>Review</th>
            </tr>
          </thead>
          <tbody>
            {items.map((r) => (
              <tr key={r.relationship_id}>
                <td><EntityLink tenant={tenant} id={r.source_entity_id} /></td>
                <td>
                  <a href={href({ name: "relationship", tenant, relationshipId: r.relationship_id })}>
                    {label(r.relationship_type)}
                  </a>
                </td>
                <td><EntityLink tenant={tenant} id={r.target_entity_id} /></td>
                <td>
                  {r.provenance}
                  {r.rule_id && <span className="muted"> · {r.rule_id}</span>}
                </td>
                <td><span className={`badge review-${r.review.status}`}>{label(r.review.status)}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {next && (
        <button type="button" onClick={() => void load(next)} disabled={loading}>
          Load more
        </button>
      )}
      {loading && <p className="muted">Loading…</p>}
    </section>
  );
}

export function RelationshipDetail({
  tenant,
  version,
  relationshipId,
  role,
}: {
  tenant: string;
  version: string;
  relationshipId: string;
  role: Role | undefined;
}) {
  const [lineage, setLineage] = useState<RelationshipLineage | null>(null);
  const [history, setHistory] = useState<RelationshipActionHistory | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(
    async (background = false) => {
      if (!background) setError(null);
      try {
        const [l, h] = await Promise.all([
          api.relationshipLineage(tenant, version, relationshipId),
          api.relationshipActions(tenant, version, relationshipId),
        ]);
        setLineage((current) => (changed(current, l) ? l : current));
        setHistory((current) => (changed(current, h) ? h : current));
      } catch (err) {
        if (background) return;
        setError(err instanceof ApiError && err.status === 404 ? "Relationship not found." : "Could not load the relationship.");
      }
    },
    [tenant, version, relationshipId],
  );

  useEffect(() => {
    void load();
  }, [load]);

  // Another analyst's review appears as soon as the server pushes it.
  useTenantEvents(tenant, error === null, (e) => {
    if (
      e.type === "resync" ||
      (e.type === "actions_recorded" &&
        e.actions.some((a) => a.target_type === "relationship" && a.target_id === relationshipId))
    )
      void load(true);
  });

  const review = async (type: string) => {
    setBusy(true);
    setNotice(null);
    try {
      const result = await api.reviewRelationship(tenant, version, relationshipId, { type, reason: reason.trim() }, newIdempotencyKey());
      setReason("");
      await load();
      setNotice(`Review recorded: ${label(result.expected_review_status)}.`);
    } catch (err) {
      setNotice(err instanceof ApiError ? `Not recorded: ${err.message}` : "Not recorded.");
    } finally {
      setBusy(false);
    }
  };

  if (error) return <p role="alert" className="error">{error}</p>;
  if (!lineage || !history) return <p className="muted">Loading…</p>;
  const r = lineage.relationship;
  const current = history.review.status;
  const canReview = role === "analyst" || role === "admin";

  return (
    <section>
      <p>
        <a href={href({ name: "relationships", tenant })}>← All relationships</a>
      </p>
      <h2>
        <EntityLink tenant={tenant} id={r.source_entity_id} /> {label(r.relationship_type)}{" "}
        <EntityLink tenant={tenant} id={r.target_entity_id} />
      </h2>
      <p>
        <span className={`badge review-${current}`}>{label(current)}</span>{" "}
        <span className="muted">
          {r.provenance}
          {r.rule_id ? ` · ${r.rule_id} v${r.rule_version}` : ""} · confidence {r.confidence} · {formatTime(r.first_seen)} →{" "}
          {formatTime(r.last_seen)}
        </span>
      </p>

      {canReview && (
        <div className="panel">
          <h3>Analyst review</h3>
          <label htmlFor="review-reason">Reason (required)</label>
          <textarea id="review-reason" value={reason} maxLength={4096} onChange={(e) => setReason(e.target.value)} />
          <div className="actions">
            {REVIEW_ACTIONS.map((a) => (
              <button
                key={a.type}
                type="button"
                disabled={busy || reason.trim().length === 0 || current === a.status}
                onClick={() => void review(a.type)}
              >
                {a.label}
              </button>
            ))}
          </div>
        </div>
      )}
      {notice && <p role="status" className="notice">{notice}</p>}

      <div className="grid">
        {lineage.derivations.length > 0 && (
          <div className="panel">
            <h3>Derivation</h3>
            {lineage.derivations.map((d) => (
              <div key={d.trigger_observation_id}>
                <p>
                  <strong>{d.rule_id}</strong> v{d.rule_version} · {label(d.reason_code)}
                </p>
                <p className="muted">Trigger observation <code>{d.trigger_observation_id}</code></p>
                <p>Supported by:</p>
                <ul>
                  {d.support_relationship_ids.map((id) => (
                    <li key={id}>
                      <a href={href({ name: "relationship", tenant, relationshipId: id })}>
                        <code>{id}</code>
                      </a>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}
        <div className="panel">
          <h3>Observations</h3>
          <ul>
            {lineage.observations.map((o) => (
              <li key={o.observation_id}>
                <code>{o.observation_id}</code> <span className="muted">{o.source} · {formatTime(o.event_time)}</span>
              </li>
            ))}
          </ul>
          {lineage.truncated.observations && <p className="muted">More observations exist.</p>}
        </div>
        <div className="panel">
          <h3>Evidence</h3>
          <ul>
            {lineage.evidence.map((e) => (
              <li key={e.evidence_id}>
                <a href={href({ name: "evidence", tenant, evidenceId: e.evidence_id })}>
                  <code>{e.evidence_id}</code>
                </a>
              </li>
            ))}
          </ul>
        </div>
      </div>

      <div className="panel">
        <h3>Review history</h3>
        {history.items.length === 0 ? (
          <p className="muted">No reviews yet.</p>
        ) : (
          <ul>
            {history.items.map((a) => (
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
