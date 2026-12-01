import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, type Scene, type ScenePage } from "./api";
import { formatTime, label } from "./format";
import { changed, LiveIndicator, SCENE_LIST_REFRESH_MS, useLive, useLiveRefresh } from "./live";
import { href, NO_FILTERS, replaceRoute, type SceneFilters } from "./router";

const STATES = ["", "observed", "confirmed", "contained", "closed"] as const;
const SEARCH_DELAY_MS = 300;

/** API query options for a filter set; dates are whole UTC days. */
function queryOptions(filters: SceneFilters) {
  return {
    state: filters.state || undefined,
    includeWithdrawn: filters.withdrawn,
    q: filters.q.trim() || undefined,
    seenFrom: filters.from ? `${filters.from}T00:00:00Z` : undefined,
    seenTo: filters.to ? `${filters.to}T23:59:59.999Z` : undefined,
    disputed: filters.review === "" ? undefined : filters.review === "disputed",
    sort: filters.sort === "id" ? ("scene_id" as const) : ("recent" as const),
  };
}

const nextToken = (page: ScenePage, filters: SceneFilters) =>
  page.page.has_more ? ((filters.sort === "id" ? page.page.next_after_scene_id : page.page.next_cursor) ?? null) : null;

const isFiltered = (f: SceneFilters) => f.q !== "" || f.state !== "" || f.review !== "" || f.from !== "" || f.to !== "" || f.withdrawn;

export function SceneList({ tenant, version, filters }: { tenant: string; version: string; filters: SceneFilters }) {
  const [scenes, setScenes] = useState<Scene[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [pages, setPages] = useState(0);
  const [live, setLive] = useLive();
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const [refreshFailed, setRefreshFailed] = useState(false);
  const [text, setText] = useState(filters.q);
  const filterKey = JSON.stringify(filters);
  // Each load or refresh takes a ticket; only the newest one may update the list, so a slow
  // response for an older filter set can never overwrite a newer one.
  const ticket = useRef(0);

  const update = useCallback(
    (change: Partial<SceneFilters>) => replaceRoute({ name: "scenes", tenant, filters: { ...filters, ...change } }),
    [tenant, filterKey],
  );

  // Typing updates the URL (and so the search) after a short pause.
  useEffect(() => setText(filters.q), [filters.q]);
  useEffect(() => {
    if (text === filters.q) return undefined;
    const timer = setTimeout(() => update({ q: text }), SEARCH_DELAY_MS);
    return () => clearTimeout(timer);
  }, [text, filters.q, update]);

  const load = useCallback(
    async (token: string | null) => {
      const mine = ++ticket.current;
      setLoading(true);
      setError(null);
      try {
        const options = queryOptions(filters);
        const page = await api.scenes(tenant, version, {
          ...options,
          after: options.sort === "scene_id" ? token : null,
          cursor: options.sort === "recent" ? token : null,
        });
        if (mine !== ticket.current) return;
        setScenes((current) => (token ? [...current, ...page.items] : page.items));
        setNext(nextToken(page, filters));
        setPages((n) => (token ? n + 1 : 1));
        setUpdatedAt(Date.now());
      } catch (err) {
        if (mine === ticket.current) setError(err instanceof ApiError ? err.message : "Could not load scenes.");
      } finally {
        if (mine === ticket.current) setLoading(false);
      }
    },
    [tenant, version, filterKey],
  );

  useEffect(() => {
    void load(null);
  }, [load]);

  // Refresh only the first page, and only while it is the only page shown, so
  // "Load more" results are never replaced underneath the reader.
  const refresh = useCallback(async () => {
    const mine = ++ticket.current;
    try {
      const page = await api.scenes(tenant, version, queryOptions(filters));
      if (mine !== ticket.current) return;
      setScenes((current) => (changed(current, page.items) ? page.items : current));
      setNext(nextToken(page, filters));
      setUpdatedAt(Date.now());
      setRefreshFailed(false);
    } catch {
      if (mine === ticket.current) setRefreshFailed(true);
    }
  }, [tenant, version, filterKey]);

  const stream = useLiveRefresh({
    tenant,
    refresh,
    intervalMs: SCENE_LIST_REFRESH_MS,
    enabled: live && pages === 1 && error === null,
    relevant: (e) => e.type === "scenes_changed" && e.scenes.some((s) => s.projection_version === version),
  });

  const filtered = isFiltered(filters);

  return (
    <section>
      <div className="toolbar">
        <h2>Attack Scenes · {tenant}</h2>
        <LiveIndicator live={live} onToggle={setLive} updatedAt={updatedAt} failed={refreshFailed} stream={stream} />
      </div>
      <form className="filters" role="search" aria-label="Filter scenes" onSubmit={(e) => e.preventDefault()}>
        <label>
          Search{" "}
          <input
            type="search"
            value={text}
            maxLength={128}
            placeholder="entity, IP, host, user…"
            onChange={(e) => setText(e.target.value)}
            aria-label="Search scenes by entity"
          />
        </label>
        <label>
          State{" "}
          <select value={filters.state} onChange={(e) => update({ state: e.target.value })} aria-label="Filter by state">
            {STATES.map((s) => (
              <option key={s} value={s}>
                {s ? label(s) : "all"}
              </option>
            ))}
          </select>
        </label>
        <label>
          Review{" "}
          <select
            value={filters.review}
            onChange={(e) => update({ review: e.target.value as SceneFilters["review"] })}
            aria-label="Filter by review"
          >
            <option value="">any</option>
            <option value="disputed">disputed</option>
            <option value="undisputed">not disputed</option>
          </select>
        </label>
        <label>
          Active from{" "}
          <input type="date" value={filters.from} onChange={(e) => update({ from: e.target.value })} aria-label="Active from (UTC)" />
        </label>
        <label>
          to{" "}
          <input type="date" value={filters.to} onChange={(e) => update({ to: e.target.value })} aria-label="Active to (UTC)" />
        </label>
        <label>
          Sort{" "}
          <select value={filters.sort} onChange={(e) => update({ sort: e.target.value as SceneFilters["sort"] })} aria-label="Sort scenes">
            <option value="recent">most recent activity</option>
            <option value="id">scene ID</option>
          </select>
        </label>
        <label>
          <input type="checkbox" checked={filters.withdrawn} onChange={(e) => update({ withdrawn: e.target.checked })} /> Show
          withdrawn
        </label>
        {filtered && (
          <button
            type="button"
            onClick={() => {
              setText("");
              replaceRoute({ name: "scenes", tenant, filters: { ...NO_FILTERS, sort: filters.sort } });
            }}
          >
            Clear filters
          </button>
        )}
      </form>
      {error && <p role="alert" className="error">{error}</p>}
      {!loading && !error && scenes.length === 0 && (
        <p className="muted">{filtered ? "No scenes match these filters." : "No Attack Scenes yet."}</p>
      )}
      {scenes.length > 0 && (
        <>
          <p className="muted" aria-live="polite">
            {scenes.length}
            {next ? "+" : ""} scene{scenes.length === 1 && !next ? "" : "s"}
            {filtered ? " match" : ""}
          </p>
          <table>
            <thead>
              <tr>
                <th>Scene</th>
                <th>State</th>
                <th>Review</th>
                <th>Active</th>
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
                  <td>
                    {formatTime(scene.first_seen)} → {formatTime(scene.last_seen)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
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
