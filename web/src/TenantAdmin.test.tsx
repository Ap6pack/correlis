import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

const ADMIN = "/api/v1/tenants/demo/admin";
type Call = { url: string; method: string; headers: Record<string, string>; body: unknown };
let calls: Call[];
let role: "admin" | "analyst";
let grants: { operator_id: string; role: string }[];

const grant = (operator_id: string, r: string) => ({
  operator_id,
  display_name: operator_id.toUpperCase(),
  operator_status: "enabled",
  role: r,
  granted_by: "root",
  granted_at: "2026-07-18T14:00:00Z",
  updated_at: "2026-07-18T14:00:00Z",
});

beforeEach(() => {
  calls = [];
  role = "admin";
  grants = [
    { operator_id: "ada", role: "admin" },
    { operator_id: "vic", role: "viewer" },
  ];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const method = init.method ?? "GET";
      calls.push({ url, method, headers: (init.headers ?? {}) as Record<string, string>, body: init.body ? JSON.parse(String(init.body)) : undefined });
      const json = (status: number, body: unknown) => new Response(body === undefined ? null : JSON.stringify(body), { status });
      if (url === "/auth/session")
        return json(200, { operator_id: "ada", display_name: "Ada", authentication: "session", csrf_token: "csrf-1", expires_at: null });
      if (url === "/api/v1/operators/me")
        return json(200, { operator_id: "ada", display_name: "Ada", tenants: [{ tenant_id: "demo", role }] });
      if (url === `${ADMIN}/projectors`)
        return json(200, {
          items: [
            {
              name: "attack-scene-projection", version: "1", status: "idle", last_processed_at: "2026-07-18T14:20:00Z",
              updated_at: "", tenant_backlog: 10000, tenant_backlog_capped: true, tenant_active_failures: 1,
              config: { policy: "correlis-root-chain/2", prunes_disputed_relationships: true },
            },
          ],
        });
      if (url === `${ADMIN}/projector-failures`)
        return json(200, {
          items: [{
            projector_name: "attack-scene-projection", projector_version: "1", observation_id: "obs-9", status: "active",
            attempt_count: 3, error_code: "projection_invariant", error_type: "X", safe_message: "<b>bad</b> lineage",
            first_failed_at: "", last_failed_at: "2026-07-18T14:21:00Z", resolved_at: null,
          }],
        });
      if (url === `${ADMIN}/grants`) return json(200, { items: grants.map((g) => grant(g.operator_id, g.role)) });
      if (url === `${ADMIN}/grant-events`)
        return json(200, { items: [{ event_id: "e1", operator_id: "vic", action: "granted", from_role: null, to_role: "viewer", actor_operator_id: "ada", request_id: "r", occurred_at: "2026-07-18T14:00:00Z" }] });
      if (method === "PUT" && url === `${ADMIN}/grants/ada`)
        return json(409, { detail: { code: "last_tenant_administrator", message: "The tenant must keep at least one enabled administrator." } });
      if (method === "PUT" && url.startsWith(`${ADMIN}/grants/`)) {
        const id = decodeURIComponent(url.split("/").pop()!);
        const r = (JSON.parse(String(init.body)) as { role: string }).role;
        grants = [...grants.filter((g) => g.operator_id !== id), { operator_id: id, role: r }];
        return json(200, { change: "granted", grant: grant(id, r) });
      }
      if (method === "DELETE" && url === `${ADMIN}/grants/vic`) {
        grants = grants.filter((g) => g.operator_id !== "vic");
        return json(204, undefined);
      }
      return json(404, { detail: { code: "not_found", message: "x" } });
    }),
  );
  window.location.hash = "#/t/demo/admin";
});

afterEach(() => vi.unstubAllGlobals());

describe("tenant administration", () => {
  it("shows projector health and failures as text", async () => {
    const { container } = render(<App />);
    await screen.findByRole("heading", { name: "Administration · demo" });
    expect(screen.getByRole("link", { name: "Admin" }).getAttribute("aria-current")).toBe("page");
    expect(screen.getByText("10000+")).toBeTruthy();
    expect(screen.getByText("policy: correlis-root-chain/2 · prunes disputed relationships: true")).toBeTruthy();
    expect(screen.getByText("<b>bad</b> lineage", { exact: false })).toBeTruthy();
    expect(container.querySelector("b")).toBeNull();
    expect(screen.getByText("granted viewer", { exact: false })).toBeTruthy();
  });

  it("grants, revokes with confirmation, and reports the last-admin refusal", async () => {
    render(<App />);
    await screen.findByRole("heading", { name: "Administration · demo" });
    await userEvent.type(screen.getByLabelText("Grant access to operator ID"), "newbie");
    await userEvent.selectOptions(screen.getByLabelText("Role for new grant"), "analyst");
    await userEvent.click(screen.getByRole("button", { name: "Grant" }));
    expect((await screen.findByRole("status")).textContent).toBe("newbie is now analyst.");
    const put = calls.find((c) => c.method === "PUT");
    expect(put?.body).toEqual({ role: "analyst" });
    expect(put?.headers["X-CSRF-Token"]).toBe("csrf-1");

    const vicRow = screen.getByText("vic", { selector: "code" }).closest("tr") as HTMLElement;
    await userEvent.click(within(vicRow).getByRole("button", { name: "Revoke" }));
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);
    await userEvent.click(within(vicRow).getByRole("button", { name: "Confirm revoke" }));
    expect((await screen.findByRole("status")).textContent).toBe("Revoked vic's access.");
    expect(screen.queryByText("vic", { selector: "code" })).toBeNull();

    const adaRow = screen.getByText("ada", { selector: "code" }).closest("tr") as HTMLElement;
    await userEvent.selectOptions(within(adaRow).getByLabelText("Role for ada"), "viewer");
    await userEvent.click(within(adaRow).getByRole("button", { name: "Save" }));
    expect((await screen.findByRole("status")).textContent).toBe(
      "Not changed: The tenant must keep at least one enabled administrator.",
    );
    expect((within(adaRow).getByLabelText("Role for ada") as HTMLSelectElement).value).toBe("admin");
  });

  it("is hidden from non-admins", async () => {
    role = "analyst";
    render(<App />);
    expect((await screen.findByRole("alert")).textContent).toContain("requires the admin role");
    expect(screen.queryByRole("link", { name: "Admin" })).toBeNull();
    expect(calls.some((c) => c.url.startsWith(ADMIN))).toBe(false);
  });
});
