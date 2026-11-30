import { useEffect, useState } from "react";
import { api, ApiError, type EntityLineage } from "./api";
import { formatTime } from "./format";
import { href } from "./router";

function show(value: unknown): string {
  return typeof value === "string" ? value : JSON.stringify(value);
}

export function EntityDetail({ tenant, version, entityId }: { tenant: string; version: string; entityId: string }) {
  const [lineage, setLineage] = useState<EntityLineage | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setLineage(null);
    setError(null);
    api
      .entityLineage(tenant, version, entityId)
      .then(setLineage)
      .catch((err) =>
        setError(err instanceof ApiError && err.status === 404 ? "Entity not found." : "Could not load the entity."),
      );
  }, [tenant, version, entityId]);

  if (error) return <p role="alert" className="error">{error}</p>;
  if (!lineage) return <p className="muted">Loading…</p>;
  const { entity } = lineage;
  const attributes = Object.entries(entity.attributes);

  return (
    <section>
      <p>
        <a href={href({ name: "relationships", tenant })}>← Relationships</a>
      </p>
      <h2>{entity.label}</h2>
      <p>
        <span className="badge">{entity.entity_type}</span> <code>{entity.entity_id}</code>{" "}
        <span className="muted">
          {formatTime(entity.first_seen)} → {formatTime(entity.last_seen)}
        </span>
      </p>
      <div className="grid">
        <div className="panel">
          <h3>Attributes</h3>
          {attributes.length === 0 ? (
            <p className="muted">None.</p>
          ) : (
            <dl>
              {attributes.map(([key, value]) => (
                <div key={key}>
                  <dt>{key}</dt>
                  <dd>
                    <code>{show(value)}</code>
                  </dd>
                </div>
              ))}
            </dl>
          )}
        </div>
        <div className="panel">
          <h3>Identity claims</h3>
          {lineage.identity_claims.length === 0 ? (
            <p className="muted">None.</p>
          ) : (
            <ul>
              {lineage.identity_claims.map((c) => (
                <li key={`${c.identity_key_name}-${show(c.value)}`}>
                  {c.identity_key_name}: <code>{show(c.value)}</code>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
      <div className="panel">
        <h3>Observations</h3>
        <ul>
          {lineage.observations.map((o) => (
            <li key={`${o.observation_id}-${o.role}`}>
              <code>{o.observation_id}</code> <span className="muted">as {o.role} · {o.source} · {formatTime(o.event_time)}</span>
            </li>
          ))}
        </ul>
        {lineage.truncated.observations && <p className="muted">More observations exist.</p>}
      </div>
    </section>
  );
}
