import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type Scene } from "./api";
import { formatTime, label } from "./format";
import { changed, LiveIndicator, SCENE_LIST_REFRESH_MS, useLive, useLiveRefresh } from "./live";
import { href } from "./router";

const STATES = ["", "observed", "confirmed", "contained", "closed"] as const;

export function SceneList({ tenant, version }: { tenant: string; version: string }) {
  const [scenes, setScenes] = useState<Scene[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [state, setState] = useState("");
  const [showWithdrawn, setShowWithdrawn] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [pages, setPages] = useState(0);
  const [live, setLive] = useLive();
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const [refreshFailed, setRefreshFailed] = useState(false);

  const load = useCallback(
    async (after: string | null) => {
      setLoading(true);
      setError(null);
      try {
        const page = await api.scenes(tenant, version, {
          after,
          state: state || undefined,
          includeWithdrawn: showWithdrawn,
        });
        setScenes((current) => (after ? [...current, ...page.items] : page.items));
        setNext(page.page.has_more ? page.page.next_after_scene_id : null);
        setPages((n) => (after ? n + 1 : 1));
        setUpdatedAt(Date.now());
      } catch (err) {
        setError(err instanceof ApiError ? err.message : "Could not load scenes.");
      } finally {
        setLoading(false);
      }
    },
    [tenant, version, state, showWithdrawn],
  );

  useEffect(() => {
    void load(null);
  }, [load]);

  // Refresh only the first page, and only while it is the only page shown, so
  // "Load more" results are never replaced underneath the reader.
  const refresh = useCallback(async () => {
    try {
      const page = await api.scenes(tenant, version, {
        state: state || undefined,
        includeWithdrawn: showWithdrawn,
      });
      setScenes((current) => (changed(current, page.items) ? page.items : current));
      setNext(page.page.has_more ? page.page.next_after_scene_id : null);
      setUpdatedAt(Date.now());
      setRefreshFailed(false);
    } catch {
      setRefreshFailed(true);
    }
  }, [tenant, version, state, showWithdrawn]);

  const stream = useLiveRefresh({
    tenant,
    refresh,
    intervalMs: SCENE_LIST_REFRESH_MS,
    enabled: live && pages === 1 && error === null,
    relevant: (e) => e.type === "scenes_changed" && e.scenes.some((s) => s.projection_version === version),
  });

  return (
    <section>
      <div className="toolbar">
        <h2>Attack Scenes · {tenant}</h2>
        <LiveIndicator live={live} onToggle={setLive} updatedAt={updatedAt} failed={refreshFailed} stream={stream} />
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
        <label>
          <input type="checkbox" checked={showWithdrawn} onChange={(e) => setShowWithdrawn(e.target.checked)} /> Show
          withdrawn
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
                  {scene.withdrawn && (
                    <>
                      {" "}
                      <span className="badge withdrawn" title={label(scene.withdrawn.reason_code)}>
                        withdrawn
                      </span>
                    </>
                  )}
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
