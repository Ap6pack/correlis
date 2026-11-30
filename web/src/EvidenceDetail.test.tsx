import { render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { href, parseRoute } from "./router";

const URL = "/api/v1/tenants/demo/evidence/ev%3A1";
const SHA = "ab".repeat(32);
let available = true;

const evidence = () => ({
  tenant_id: "demo",
  evidence_id: "ev:1",
  type: "raw_event",
  source: "suricata",
  locator: '<script>alert("x")</script>',
  sha256: SHA,
  collected_at: "2026-07-18T14:08:00Z",
  metadata: {},
  content: available
    ? { available: true, size_bytes: 2048, media_type: "application/json", stored_at: "2026-07-18T14:09:00Z" }
    : { available: false, size_bytes: null, media_type: null, stored_at: null },
});

beforeEach(() => {
  available = true;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
      if (url === "/auth/session")
        return json(200, { operator_id: "ada", display_name: "Ada", authentication: "session", csrf_token: "c", expires_at: null });
      if (url === "/api/v1/operators/me")
        return json(200, { operator_id: "ada", display_name: "Ada", tenants: [{ tenant_id: "demo", role: "viewer" }] });
      if (url === URL) return json(200, evidence());
      return json(404, { detail: { code: "not_found", message: "x" } });
    }),
  );
});

afterEach(() => vi.unstubAllGlobals());

describe("evidence detail", () => {
  it("round-trips the evidence route", () => {
    const route = { name: "evidence", tenant: "demo", evidenceId: "ev:1/2" } as const;
    expect(parseRoute(href(route))).toEqual(route);
  });

  it("shows reference metadata inertly and offers an attachment download", async () => {
    window.location.hash = href({ name: "evidence", tenant: "demo", evidenceId: "ev:1" });
    const { container } = render(<App />);
    const link = await screen.findByRole("link", { name: "Download raw evidence" });
    expect(link.getAttribute("href")).toBe(`${URL}/content`);
    expect(link.hasAttribute("download")).toBe(true);
    expect(screen.getByText(SHA)).toBeTruthy();
    expect(screen.getByText("2.0 KiB · application/json", { exact: false })).toBeTruthy();
    expect(screen.getByText('<script>alert("x")</script>')).toBeTruthy();
    expect(container.querySelector("script")).toBeNull();
  });

  it("says when content was not uploaded", async () => {
    available = false;
    window.location.hash = href({ name: "evidence", tenant: "demo", evidenceId: "ev:1" });
    render(<App />);
    expect(await screen.findByText("The collector has not uploaded the raw content for this evidence.")).toBeTruthy();
    expect(screen.queryByRole("link", { name: "Download raw evidence" })).toBeNull();
  });

  it("reports missing evidence", async () => {
    window.location.hash = href({ name: "evidence", tenant: "demo", evidenceId: "nope" });
    render(<App />);
    expect((await screen.findByRole("alert")).textContent).toBe("Evidence not found.");
  });
});
