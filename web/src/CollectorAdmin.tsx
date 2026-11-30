import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type CollectorEvent, type TenantCollector } from "./api";
import { formatTime, label } from "./format";

/** A button that needs a second, explicit click before it acts. */
function ConfirmButton({
  labelText,
  confirmText,
  onConfirm,
}: {
  labelText: string;
  confirmText: string;
  onConfirm: () => Promise<void>;
}) {
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  if (!confirming)
    return (
      <button type="button" onClick={() => setConfirming(true)}>
        {labelText}
      </button>
    );
  return (
    <>
      <button
        type="button"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          try {
            await onConfirm();
          } finally {
            setBusy(false);
            setConfirming(false);
          }
        }}
      >
        {confirmText}
      </button>{" "}
      <button type="button" disabled={busy} onClick={() => setConfirming(false)}>
        Cancel
      </button>
    </>
  );
}

export function CollectorAdmin({ tenant }: { tenant: string }) {
  const [collectors, setCollectors] = useState<TenantCollector[] | null>(null);
  const [events, setEvents] = useState<CollectorEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [c, e] = await Promise.all([api.collectors(tenant), api.collectorEvents(tenant)]);
      setCollectors(c.items);
      setEvents(e.items);
      setError(null);
    } catch {
      setError("Could not load collectors.");
    }
  }, [tenant]);

  useEffect(() => {
    void load();
  }, [load]);

  const act = async (fn: () => Promise<{ change: string }>, done: string, already: string) => {
    setNotice(null);
    try {
      const result = await fn();
      await load();
      setNotice(result.change === "changed" ? done : already);
    } catch (err) {
      setNotice(err instanceof ApiError ? `Not changed: ${err.message}` : "Not changed.");
    }
  };

  return (
    <div className="panel">
      <h3>Collectors</h3>
      {notice && (
        <p role="status" className="notice">
          {notice}
        </p>
      )}
      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}
      {collectors && collectors.length === 0 && <p className="muted">No collectors are registered for this tenant.</p>}
      {collectors?.map((c) => (
        <div key={c.collector_id} className="collector" data-testid={`collector-${c.collector_id}`}>
          <h4>
            {c.name} <code>{c.collector_id}</code>{" "}
            <span className={`badge collector-${c.status}`}>{c.status}</span>
          </h4>
          <p className="muted">
            source <code>{c.source}</code> · last sign-in {formatTime(c.last_authenticated_at)} · latest event{" "}
            {formatTime(c.latest_event_time)} ·{" "}
            <span className={c.auth_failures_24h > 0 ? "error" : undefined}>
              {c.auth_failures_24h} failed sign-in{c.auth_failures_24h === 1 ? "" : "s"} in 24 h
            </span>
          </p>
          <ul>
            {c.credentials.map((k) => (
              <li key={k.credential_id}>
                {k.name} <code>{k.credential_id}</code>{" "}
                <span className={`badge credential-${k.state}`}>{k.state}</span>{" "}
                <span className="muted">
                  last used {formatTime(k.last_used_at)} · expires {k.expires_at ? formatTime(k.expires_at) : "never"}
                </span>{" "}
                {k.state !== "revoked" && (
                  <ConfirmButton
                    labelText="Revoke"
                    confirmText="Confirm revoke"
                    onConfirm={() =>
                      act(
                        () => api.revokeCollectorCredential(tenant, c.collector_id, k.credential_id),
                        `Revoked credential ${k.name} of ${c.collector_id}.`,
                        `Credential ${k.name} was already revoked.`,
                      )
                    }
                  />
                )}
              </li>
            ))}
            {c.credentials.length === 0 && <li className="muted">No credentials.</li>}
          </ul>
          {c.status === "enabled" ? (
            <ConfirmButton
              labelText="Disable collector"
              confirmText="Confirm disable"
              onConfirm={() =>
                act(
                  () => api.setCollectorEnabled(tenant, c.collector_id, false),
                  `Disabled ${c.collector_id}; none of its credentials can sign in.`,
                  `${c.collector_id} was already disabled.`,
                )
              }
            />
          ) : (
            <button
              type="button"
              onClick={() =>
                void act(
                  () => api.setCollectorEnabled(tenant, c.collector_id, true),
                  `Enabled ${c.collector_id}.`,
                  `${c.collector_id} was already enabled.`,
                )
              }
            >
              Enable collector
            </button>
          )}
        </div>
      ))}
      <p className="muted">
        Issuing new collector credentials is done with <code>correlis-admin credentials issue</code>, which
        shows the token once.
      </p>
      <h4>Recent collector changes</h4>
      {events.length === 0 ? (
        <p className="muted">No changes made here yet.</p>
      ) : (
        <ul>
          {events.map((e) => (
            <li key={e.event_id}>
              <strong>{e.collector_id}</strong> {label(e.action)}
              {e.credential_id && (
                <>
                  {" "}
                  <code>{e.credential_id}</code>
                </>
              )}{" "}
              by {e.actor_operator_id} <span className="muted">{formatTime(e.occurred_at)}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
