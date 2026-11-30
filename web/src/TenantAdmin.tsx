import { useCallback, useEffect, useState } from "react";
import {
  api,
  ApiError,
  type GrantEvent,
  type ProjectorFailure,
  type ProjectorStatus,
  type Role,
  type TenantGrant,
} from "./api";
import { CollectorAdmin } from "./CollectorAdmin";
import { formatTime, label } from "./format";

const ROLES: Role[] = ["viewer", "analyst", "admin"];

function configSummary(config: ProjectorStatus["config"]): string {
  if (!config) return "—";
  return Object.entries(config)
    .map(([key, value]) => `${label(key)}: ${String(value)}`)
    .join(" · ");
}

function GrantRow({
  grant,
  isSelf,
  onSave,
  onRevoke,
}: {
  grant: TenantGrant;
  isSelf: boolean;
  onSave: (operatorId: string, role: Role) => Promise<boolean>;
  onRevoke: (operatorId: string) => Promise<boolean>;
}) {
  const [role, setRole] = useState<Role>(grant.role);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => setRole(grant.role), [grant.role]);
  const run = async (fn: () => Promise<boolean>) => {
    setBusy(true);
    try {
      // A refused change leaves the row showing the role the operator really has.
      if (!(await fn())) setRole(grant.role);
    } finally {
      setBusy(false);
      setConfirming(false);
    }
  };
  return (
    <tr>
      <td>
        {grant.display_name} <code>{grant.operator_id}</code>
        {isSelf && <span className="muted"> (you)</span>}
        {grant.operator_status !== "enabled" && <span className="badge disputed"> {grant.operator_status}</span>}
      </td>
      <td>
        <select
          aria-label={`Role for ${grant.operator_id}`}
          value={role}
          onChange={(e) => setRole(e.target.value as Role)}
          disabled={busy}
        >
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {r}
            </option>
          ))}
        </select>{" "}
        <button type="button" disabled={busy || role === grant.role} onClick={() => void run(() => onSave(grant.operator_id, role))}>
          Save
        </button>
      </td>
      <td className="muted">
        {grant.granted_by} · {formatTime(grant.updated_at)}
      </td>
      <td>
        {confirming ? (
          <>
            <button type="button" disabled={busy} onClick={() => void run(() => onRevoke(grant.operator_id))}>
              Confirm revoke
            </button>{" "}
            <button type="button" disabled={busy} onClick={() => setConfirming(false)}>
              Cancel
            </button>
          </>
        ) : (
          <button type="button" disabled={busy} onClick={() => setConfirming(true)}>
            Revoke
          </button>
        )}
      </td>
    </tr>
  );
}

export function TenantAdmin({ tenant, currentOperatorId }: { tenant: string; currentOperatorId: string }) {
  const [projectors, setProjectors] = useState<ProjectorStatus[] | null>(null);
  const [failures, setFailures] = useState<ProjectorFailure[]>([]);
  const [grants, setGrants] = useState<TenantGrant[]>([]);
  const [events, setEvents] = useState<GrantEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [newOperator, setNewOperator] = useState("");
  const [newRole, setNewRole] = useState<Role>("viewer");

  const load = useCallback(async () => {
    try {
      const [p, f, g, e] = await Promise.all([
        api.projectors(tenant),
        api.projectorFailures(tenant),
        api.grants(tenant),
        api.grantEvents(tenant),
      ]);
      setProjectors(p.items);
      setFailures(f.items);
      setGrants(g.items);
      setEvents(e.items);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError && err.status === 404 ? "Administration is not available." : "Could not load administration data.");
    }
  }, [tenant]);

  useEffect(() => {
    void load();
  }, [load]);

  const change = async (fn: () => Promise<string>): Promise<boolean> => {
    setNotice(null);
    try {
      const message = await fn();
      await load();
      setNotice(message);
      return true;
    } catch (err) {
      setNotice(err instanceof ApiError ? `Not changed: ${err.message}` : "Not changed.");
      return false;
    }
  };
  const save = (operatorId: string, role: Role) =>
    change(async () => {
      const result = await api.setGrant(tenant, operatorId, role);
      return result.change === "unchanged" ? `${operatorId} already has ${role}.` : `${operatorId} is now ${role}.`;
    });
  const revoke = (operatorId: string) =>
    change(async () => {
      await api.revokeGrant(tenant, operatorId);
      return `Revoked ${operatorId}'s access.`;
    });

  if (error) return <p role="alert" className="error">{error}</p>;
  if (!projectors) return <p className="muted">Loading…</p>;

  return (
    <section>
      <h2>Administration · {tenant}</h2>
      {notice && <p role="status" className="notice">{notice}</p>}

      <div className="panel">
        <h3>Projectors</h3>
        <p className="muted">
          Backlog counts this tenant's observations a projector has not processed yet. Pausing, resuming, and retrying
          failures are done with <code>correlis-admin</code>.
        </p>
        <table>
          <thead>
            <tr>
              <th>Projector</th>
              <th>Status</th>
              <th>Backlog</th>
              <th>Failures</th>
              <th>Last processed</th>
              <th>Configuration</th>
            </tr>
          </thead>
          <tbody>
            {projectors.map((p) => (
              <tr key={`${p.name}/${p.version}`}>
                <td>
                  <code>
                    {p.name}/{p.version}
                  </code>
                </td>
                <td>
                  <span className={`badge projector-${p.status}`}>{p.status}</span>
                </td>
                <td>{p.tenant_backlog_capped ? `${p.tenant_backlog}+` : p.tenant_backlog}</td>
                <td>{p.tenant_active_failures}</td>
                <td>{formatTime(p.last_processed_at)}</td>
                <td className="muted">{configSummary(p.config)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {failures.length > 0 && (
          <>
            <h4>Active failures in this tenant</h4>
            <ul>
              {failures.map((f) => (
                <li key={`${f.projector_name}/${f.projector_version}/${f.observation_id}`}>
                  <code>{f.observation_id}</code> in {f.projector_name}/{f.projector_version}: {f.safe_message}{" "}
                  <span className="muted">
                    ({f.error_code}, {f.attempt_count} attempts, last {formatTime(f.last_failed_at)})
                  </span>
                </li>
              ))}
            </ul>
          </>
        )}
      </div>

      <CollectorAdmin tenant={tenant} />

      <div className="panel">
        <h3>Access</h3>
        <table>
          <thead>
            <tr>
              <th>Operator</th>
              <th>Role</th>
              <th>Granted by</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {grants.map((g) => (
              <GrantRow
                key={g.operator_id}
                grant={g}
                isSelf={g.operator_id === currentOperatorId}
                onSave={save}
                onRevoke={revoke}
              />
            ))}
          </tbody>
        </table>
        <form
          className="actions"
          onSubmit={(e) => {
            e.preventDefault();
            const id = newOperator.trim();
            if (id) void save(id, newRole).then((ok) => ok && setNewOperator(""));
          }}
        >
          <label htmlFor="grant-operator">Grant access to operator ID</label>
          <input id="grant-operator" value={newOperator} onChange={(e) => setNewOperator(e.target.value)} maxLength={128} />
          <select aria-label="Role for new grant" value={newRole} onChange={(e) => setNewRole(e.target.value as Role)}>
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
          <button type="submit" disabled={newOperator.trim().length === 0}>
            Grant
          </button>
        </form>
        <p className="muted">
          Operators and their sign-in identities are created with <code>correlis-admin</code>. The tenant always keeps
          at least one enabled administrator.
        </p>
      </div>

      <div className="panel">
        <h3>Recent access changes</h3>
        {events.length === 0 ? (
          <p className="muted">No changes made here yet.</p>
        ) : (
          <ul>
            {events.map((e) => (
              <li key={e.event_id}>
                <strong>{e.operator_id}</strong>{" "}
                {e.action === "granted"
                  ? `granted ${e.to_role}`
                  : e.action === "revoked"
                    ? `revoked (was ${e.from_role})`
                    : `${e.from_role} → ${e.to_role}`}{" "}
                by {e.actor_operator_id} <span className="muted">{formatTime(e.occurred_at)}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
