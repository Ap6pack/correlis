import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

const ADMIN = "/api/v1/tenants/demo/admin";
type Call = { url: string; method: string; headers: Record<string, string>; body: unknown };
let calls: Call[];
let role: "admin" | "analyst";
let grants: { operator_id: string; role: string }[];
let credState = "active";
let collectorStatus = "enabled";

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
  credState = "active";
  collectorStatus = "enabled";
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
      if (url === `${ADMIN}/collectors`)
        return json(200, {
          items: [{
            collector_id: "ids", name: "IDS sensor", source: "suricata", status: collectorStatus,
            created_at: "", disabled_at: null, last_authenticated_at: "2026-07-18T14:09:00Z",
            latest_event_time: "2026-07-18T14:08:00Z", auth_failures_24h: 2,
            credentials: [
              { credential_id: "cred-1", name: "primary", state: credState, created_at: "", expires_at: null, revoked_at: null, last_used_at: "2026-07-18T14:09:00Z" },
              { credential_id: "cred-0", name: "old", state: "revoked", created_at: "", expires_at: null, revoked_at: "", last_used_at: null },
            ],
          }],
        });
      if (url === `${ADMIN}/collector-events`) return json(200, { items: [] });
      if (method === "POST" && url === `${ADMIN}/collectors/ids/credentials/cred-1/revoke`) {
        credState = "revoked";
        return json(200, { change: "changed" });
      }
      if (method === "POST" && url === `${ADMIN}/collectors/ids/disable`) {
        collectorStatus = "disabled";
        return json(200, { change: "changed" });
      }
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

  it("revokes collector credentials and disables collectors after confirmation", async () => {
    render(<App />);
    const card = await screen.findByTestId("collector-ids");
    expect(card.textContent).toContain("2 failed sign-ins in 24 h");
    expect(within(card).getAllByRole("button", { name: "Revoke" })).toHaveLength(1);
    await userEvent.click(within(card).getByRole("button", { name: "Revoke" }));
    expect(calls.some((c) => c.method === "POST")).toBe(false);
    await userEvent.click(within(card).getByRole("button", { name: "Confirm revoke" }));
    expect((await screen.findByText("Revoked credential primary of ids.")).getAttribute("role")).toBe("status");
    const post = calls.find((c) => c.method === "POST");
    expect(post?.headers["X-CSRF-Token"]).toBe("csrf-1");
    expect(within(screen.getByTestId("collector-ids")).queryByRole("button", { name: "Revoke" })).toBeNull();

    await userEvent.click(within(screen.getByTestId("collector-ids")).getByRole("button", { name: "Disable collector" }));
    await userEvent.click(within(screen.getByTestId("collector-ids")).getByRole("button", { name: "Confirm disable" }));
    await screen.findByText("Disabled ids; none of its credentials can sign in.");
    expect(within(screen.getByTestId("collector-ids")).getByRole("button", { name: "Enable collector" })).toBeTruthy();
  });
});
