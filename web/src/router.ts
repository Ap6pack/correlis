import { useEffect, useState } from "react";

// Hash routes keep deep links working without server-side fallbacks:
//   #/                           tenant chooser
//   #/t/<tenant>[?filters]       scene list (q, state, review, from, to, sort, withdrawn)
//   #/t/<tenant>/s/<scene id>    scene detail
//   #/t/<tenant>/r               relationship list
//   #/t/<tenant>/r/<id>          relationship detail
//   #/t/<tenant>/e/<entity id>   entity detail
//   #/t/<tenant>/v/<evidence id> evidence detail
//   #/t/<tenant>/admin           tenant administration
/** Scene list filters, kept in the URL so a filtered view can be shared. */
export interface SceneFilters {
  q: string;
  state: string;
  review: "" | "disputed" | "undisputed";
  from: string;
  to: string;
  sort: "recent" | "id";
  withdrawn: boolean;
}

export const NO_FILTERS: SceneFilters = { q: "", state: "", review: "", from: "", to: "", sort: "recent", withdrawn: false };

const DATE = /^\d{4}-\d{2}-\d{2}$/;

export function parseFilters(query: string): SceneFilters {
  const p = new URLSearchParams(query);
  const review = p.get("review");
  const from = p.get("from") ?? "";
  const to = p.get("to") ?? "";
  return {
    q: (p.get("q") ?? "").slice(0, 128),
    state: p.get("state") ?? "",
    review: review === "disputed" || review === "undisputed" ? review : "",
    from: DATE.test(from) ? from : "",
    to: DATE.test(to) ? to : "",
    sort: p.get("sort") === "id" ? "id" : "recent",
    withdrawn: p.get("withdrawn") === "1",
  };
}

function filterQuery(filters: SceneFilters): string {
  const p = new URLSearchParams();
  if (filters.q) p.set("q", filters.q);
  if (filters.state) p.set("state", filters.state);
  if (filters.review) p.set("review", filters.review);
  if (filters.from) p.set("from", filters.from);
  if (filters.to) p.set("to", filters.to);
  if (filters.sort !== "recent") p.set("sort", filters.sort);
  if (filters.withdrawn) p.set("withdrawn", "1");
  return p.size ? `?${p}` : "";
}

export type Route =
  | { name: "home" }
  | { name: "scenes"; tenant: string; filters?: SceneFilters }
  | { name: "scene"; tenant: string; sceneId: string }
  | { name: "relationships"; tenant: string }
  | { name: "relationship"; tenant: string; relationshipId: string }
  | { name: "entity"; tenant: string; entityId: string }
  | { name: "evidence"; tenant: string; evidenceId: string }
  | { name: "admin"; tenant: string };

export function parseRoute(hash: string): Route {
  const [path = "", query = ""] = hash.replace(/^#\/?/, "").split("?", 2);
  const parts = path.split("/").filter(Boolean).map(decodeURIComponent);
  if (parts[0] === "t" && parts[1]) {
    if (parts[2] === "s" && parts[3]) return { name: "scene", tenant: parts[1], sceneId: parts[3] };
    if (parts[2] === "r" && parts[3]) return { name: "relationship", tenant: parts[1], relationshipId: parts[3] };
    if (parts[2] === "r") return { name: "relationships", tenant: parts[1] };
    if (parts[2] === "e" && parts[3]) return { name: "entity", tenant: parts[1], entityId: parts[3] };
    if (parts[2] === "admin") return { name: "admin", tenant: parts[1] };
    if (parts[2] === "v" && parts[3]) return { name: "evidence", tenant: parts[1], evidenceId: parts[3] };
    return { name: "scenes", tenant: parts[1], filters: parseFilters(query) };
  }
  return { name: "home" };
}

export function href(route: Route): string {
  switch (route.name) {
    case "home":
      return "#/";
    case "scenes":
      return `#/t/${encodeURIComponent(route.tenant)}${route.filters ? filterQuery(route.filters) : ""}`;
    case "scene":
      return `#/t/${encodeURIComponent(route.tenant)}/s/${encodeURIComponent(route.sceneId)}`;
    case "relationships":
      return `#/t/${encodeURIComponent(route.tenant)}/r`;
    case "relationship":
      return `#/t/${encodeURIComponent(route.tenant)}/r/${encodeURIComponent(route.relationshipId)}`;
    case "entity":
      return `#/t/${encodeURIComponent(route.tenant)}/e/${encodeURIComponent(route.entityId)}`;
    case "admin":
      return `#/t/${encodeURIComponent(route.tenant)}/admin`;
    case "evidence":
      return `#/t/${encodeURIComponent(route.tenant)}/v/${encodeURIComponent(route.evidenceId)}`;
  }
}

/** Change the current URL without adding a history entry (for filter edits). */
export function replaceRoute(route: Route) {
  window.history.replaceState(null, "", href(route));
  window.dispatchEvent(new HashChangeEvent("hashchange"));
}

export function useRoute(): Route {
  const [route, setRoute] = useState(() => parseRoute(window.location.hash));
  useEffect(() => {
    const onChange = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return route;
}
