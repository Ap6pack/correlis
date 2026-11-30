import { useEffect, useState } from "react";

// Hash routes keep deep links working without server-side fallbacks:
//   #/                           tenant chooser
//   #/t/<tenant>                 scene list
//   #/t/<tenant>/s/<scene id>    scene detail
export type Route =
  | { name: "home" }
  | { name: "scenes"; tenant: string }
  | { name: "scene"; tenant: string; sceneId: string };

export function parseRoute(hash: string): Route {
  const parts = hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  if (parts[0] === "t" && parts[1]) {
    if (parts[2] === "s" && parts[3]) return { name: "scene", tenant: parts[1], sceneId: parts[3] };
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
