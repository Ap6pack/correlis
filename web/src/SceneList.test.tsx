import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { href, NO_FILTERS, parseFilters, parseRoute } from "./router";

const BASE = "/api/v1/tenants/demo/attack-scene-projections/1/scenes";
let urls: string[];

const scene = (id: string) => ({
  scene_id: id,
  projection_version: "1",
  title: `Attack Scene ${id}`,
  state: "observed",
  first_seen: "2026-07-18T14:00:00Z",
  last_seen: "2026-07-18T14:14:00Z",
  summary: null,
  uncertainty: [],
  updated_at: "",
  review_summary: {
    disputed: false, root_relationship_id: null, root_review_status: null, root_disputed: false,
    relationship_count: 1, confirmed: 0, rejected: 0, suppressed: 0, unreviewed: 1,
  },
  withdrawn: null,
});

beforeEach(() => {
  urls = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
      if (url === "/auth/session")
        return json({ operator_id: "ada", display_name: "Ada", authentication: "session", csrf_token: "c", expires_at: null });
      if (url === "/api/v1/operators/me")
        return json({ operator_id: "ada", display_name: "Ada", tenants: [{ tenant_id: "demo", role: "viewer" }] });
      if (url.startsWith(BASE)) {
        urls.push(url);
        const query = new URLSearchParams(url.split("?")[1] ?? "");
        if (query.get("q") === "nothing") return json({ items: [], page: { has_more: false, next_after_scene_id: null, next_cursor: null } });
        if (query.get("cursor") === "c-2") return json({ items: [scene("third")], page: { has_more: false, next_after_scene_id: null, next_cursor: null } });
        if (query.get("after_scene_id") === "second") return json({ items: [scene("third")], page: { has_more: false, next_after_scene_id: null, next_cursor: null } });
        const sortById = query.get("sort") === "scene_id";
        return json({
          items: [scene("first"), scene("second")],
          page: { has_more: true, next_after_scene_id: sortById ? "second" : null, next_cursor: sortById ? null : "c-2" },
        });
      }
      return new Response(JSON.stringify({ detail: { code: "not_found", message: "x" } }), { status: 404 });
    }),
  );
});

afterEach(() => vi.unstubAllGlobals());

const lastQuery = () => new URLSearchParams(urls[urls.length - 1]?.split("?")[1] ?? "");

describe("scene filters in the URL", () => {
  it("round-trips filters and drops invalid values", () => {
    const filters = { q: "web-01", state: "confirmed", review: "disputed", from: "2026-07-01", to: "2026-07-31", sort: "id", withdrawn: true } as const;
    const route = { name: "scenes", tenant: "demo", filters } as const;
    expect(parseRoute(href(route))).toEqual(route);
    expect(href({ name: "scenes", tenant: "demo", filters: NO_FILTERS })).toBe("#/t/demo");
    expect(parseFilters("review=evil&from=yesterday&sort=sideways&withdrawn=yes")).toEqual(NO_FILTERS);
    expect(parseRoute("#/t/demo")).toEqual({ name: "scenes", tenant: "demo", filters: NO_FILTERS });
  });
});

describe("scene search and filters", () => {
  it("debounces the search box and maps every control to the API", async () => {
    window.location.hash = "#/t/demo";
    render(<App />);
    await screen.findByRole("link", { name: "Attack Scene first" });
    expect(lastQuery().get("sort")).toBe("recent");
    expect(screen.getByText("2+ scenes")).toBeTruthy();

    const search = screen.getByLabelText("Search scenes by entity");
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.type(search, "web");
    const before = urls.length;
    await act(async () => vi.advanceTimersByTimeAsync(100));
    expect(urls.length).toBe(before);
    await act(async () => vi.advanceTimersByTimeAsync(400));
    vi.useRealTimers();
    await screen.findByText("2+ scenes match");
    expect(lastQuery().get("q")).toBe("web");
    const searched = urls.map((u) => new URLSearchParams(u.split("?")[1] ?? "").get("q")).filter(Boolean);
    expect(searched).toEqual(["web"]);
    expect(window.location.hash).toBe("#/t/demo?q=web");

    await userEvent.selectOptions(screen.getByLabelText("Filter by review"), "disputed");
    await screen.findByText("2+ scenes match");
    expect(lastQuery().get("disputed")).toBe("true");
    await userEvent.selectOptions(screen.getByLabelText("Filter by review"), "undisputed");
    expect(lastQuery().get("disputed")).toBe("false");

    await userEvent.type(screen.getByLabelText("Active from (UTC)"), "2026-07-01");
    expect(lastQuery().get("seen_from")).toBe("2026-07-01T00:00:00Z");
    await userEvent.type(screen.getByLabelText("Active to (UTC)"), "2026-07-31");
    expect(lastQuery().get("seen_to")).toBe("2026-07-31T23:59:59.999Z");

    await userEvent.click(screen.getByRole("button", { name: "Load more" }));
    await screen.findByRole("link", { name: "Attack Scene third" });
    expect(lastQuery().get("cursor")).toBe("c-2");

    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(window.location.hash).toBe("#/t/demo");
    expect((screen.getByLabelText("Search scenes by entity") as HTMLInputElement).value).toBe("");
  });

  it("opens deep links with their filters, pages by ID, and says when nothing matches", async () => {
    window.location.hash = "#/t/demo?q=db&state=confirmed&sort=id&withdrawn=1";
    render(<App />);
    await screen.findByRole("link", { name: "Attack Scene first" });
    expect((screen.getByLabelText("Search scenes by entity") as HTMLInputElement).value).toBe("db");
    expect((screen.getByLabelText("Filter by state") as HTMLSelectElement).value).toBe("confirmed");
    expect(Object.fromEntries(lastQuery())).toEqual({ state: "confirmed", include_withdrawn: "true", q: "db", sort: "scene_id" });
    await userEvent.click(screen.getByRole("button", { name: "Load more" }));
    await screen.findByRole("link", { name: "Attack Scene third" });
    expect(lastQuery().get("after_scene_id")).toBe("second");

    window.location.hash = "#/t/demo?q=nothing";
    expect(await screen.findByText("No scenes match these filters.")).toBeTruthy();
  });
});

describe("out-of-order responses", () => {
  it("never lets an older search overwrite a newer one", async () => {
    const releases: Record<string, () => void> = {};
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
        if (url === "/auth/session")
          return json({ operator_id: "ada", display_name: "Ada", authentication: "session", csrf_token: "c", expires_at: null });
        if (url === "/api/v1/operators/me")
          return json({ operator_id: "ada", display_name: "Ada", tenants: [{ tenant_id: "demo", role: "viewer" }] });
        const q = new URLSearchParams(url.split("?")[1] ?? "").get("q") ?? "all";
        await new Promise<void>((resolve) => (releases[q] = resolve));
        return json({ items: [scene(`result-${q}`)], page: { has_more: false, next_after_scene_id: null, next_cursor: null } });
      }),
    );
    window.location.hash = "#/t/demo?q=old";
    render(<App />);
    await vi.waitFor(() => expect(releases.old).toBeDefined());
    window.location.hash = "#/t/demo?q=new";
    await vi.waitFor(() => expect(releases.new).toBeDefined());
    await act(async () => releases.new?.());
    await screen.findByRole("link", { name: "Attack Scene result-new" });
    await act(async () => releases.old?.());
    expect(screen.queryByRole("link", { name: "Attack Scene result-old" })).toBeNull();
    expect(screen.getByRole("link", { name: "Attack Scene result-new" })).toBeTruthy();
  });
});
