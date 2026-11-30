import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type Scene } from "./api";
import { formatTime, label } from "./format";
import { href } from "./router";

const STATES = ["", "observed", "confirmed", "contained", "closed"] as const;

export function SceneList({ tenant, version }: { tenant: string; version: string }) {
  const [scenes, setScenes] = useState<Scene[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [state, setState] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(
    async (after: string | null) => {
      setLoading(true);
      setError(null);
      try {
        const page = await api.scenes(tenant, version, { after, state: state || undefined });
        setScenes((current) => (after ? [...current, ...page.items] : page.items));
        setNext(page.page.has_more ? page.page.next_after_scene_id : null);
      } catch (err) {
        setError(err instanceof ApiError ? err.message : "Could not load scenes.");
      } finally {
        setLoading(false);
      }
    },
    [tenant, version, state],
  );

  useEffect(() => {
    void load(null);
  }, [load]);

  return (
    <section>
      <div className="toolbar">
        <h2>Attack Scenes · {tenant}</h2>
        <label>
          State{" "}
          <select value={state} onChange={(e) => setState(e.target.value)} aria-label="Filter by state">
            {STATES.map((s) => (
              <option key={s} value={s}>
                {s ? label(s) : "all"}
              </option>
            ))}
          </select>
        </label>
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      {!loading && !error && scenes.length === 0 && <p className="muted">No Attack Scenes yet.</p>}
      {scenes.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Scene</th>
              <th>State</th>
              <th>Review</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {scenes.map((scene) => (
              <tr key={scene.scene_id}>
                <td>
                  <a href={href({ name: "scene", tenant, sceneId: scene.scene_id })}>{scene.title}</a>
                </td>
                <td>
                  <span className={`badge state-${scene.state}`}>{label(scene.state)}</span>
                </td>
                <td>
                  {scene.review_summary.disputed ? (
                    <span className="badge disputed" title="A member relationship is rejected or suppressed">
                      disputed
                    </span>
                  ) : (
                    <span className="muted">—</span>
                  )}
                </td>
                <td>{formatTime(scene.last_seen)}</td>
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
