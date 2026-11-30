import { useEffect, useState } from "react";

// Hash routes keep deep links working without server-side fallbacks:
//   #/                           tenant chooser
//   #/t/<tenant>                 scene list
//   #/t/<tenant>/s/<scene id>    scene detail
//   #/t/<tenant>/r               relationship list
//   #/t/<tenant>/r/<id>          relationship detail
//   #/t/<tenant>/e/<entity id>   entity detail
//   #/t/<tenant>/v/<evidence id> evidence detail
//   #/t/<tenant>/admin           tenant administration
export type Route =
  | { name: "home" }
  | { name: "scenes"; tenant: string }
  | { name: "scene"; tenant: string; sceneId: string }
  | { name: "relationships"; tenant: string }
  | { name: "relationship"; tenant: string; relationshipId: string }
  | { name: "entity"; tenant: string; entityId: string }
  | { name: "evidence"; tenant: string; evidenceId: string }
  | { name: "admin"; tenant: string };

export function parseRoute(hash: string): Route {
  const parts = hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  if (parts[0] === "t" && parts[1]) {
    if (parts[2] === "s" && parts[3]) return { name: "scene", tenant: parts[1], sceneId: parts[3] };
    if (parts[2] === "r" && parts[3]) return { name: "relationship", tenant: parts[1], relationshipId: parts[3] };
    if (parts[2] === "r") return { name: "relationships", tenant: parts[1] };
    if (parts[2] === "e" && parts[3]) return { name: "entity", tenant: parts[1], entityId: parts[3] };
    if (parts[2] === "admin") return { name: "admin", tenant: parts[1] };
    if (parts[2] === "v" && parts[3]) return { name: "evidence", tenant: parts[1], evidenceId: parts[3] };
    return { name: "scenes", tenant: parts[1] };
  }
  return { name: "home" };
}

export function href(route: Route): string {
  switch (route.name) {
    case "home":
      return "#/";
    case "scenes":
      return `#/t/${encodeURIComponent(route.tenant)}`;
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

export function useRoute(): Route {
  const [route, setRoute] = useState(() => parseRoute(window.location.hash));
  useEffect(() => {
    const onChange = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return route;
}
