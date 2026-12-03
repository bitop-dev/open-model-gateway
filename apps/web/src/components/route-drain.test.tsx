// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import { abortRequests } from "../lib/api";
import { markup, testClient } from "../lib/test-fixtures";
import { drainEndDefault, drainRequestUntil, drainUntil, drainView, type Drain } from "../lib/governance";
import { ConnectionDrainPanel, RouteDrain, connectionDrainPath, deploymentDrainPath } from "./route-drain";
import { ActionProvider } from "./ui";

beforeEach(() => {
  document.cookie = "omg_csrf=test-csrf; Path=/";
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
});
afterEach(() => { cleanup(); abortRequests(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const drain = (over: Partial<Drain> = {}): Drain => ({ reason: "Replacing the GPU node", until: null, state: "active", drained_at: "2026-11-26T10:00:00Z", drained_by: { id: "u1", label: "Operator One" }, ...over });

describe("a drain in words (#49)", () => {
  it("states an active drain, its end or none, who and when", () => {
    expect(drainView(null)).toEqual({ state: "Not drained", facts: [] });
    const open = drainView(drain());
    expect(open.state).toBe("Drained · takes no new requests");
    expect(open.facts).toEqual([
      { label: "Until", value: "Until someone ends it" },
      { label: "Reason", value: "Replacing the GPU node" },
      { label: "Drained by", value: "Operator One" },
      { label: "Drained at", value: "2026-11-26T10:00:00Z", time: true },
    ]);
    expect(drainView(drain({ until: "2026-11-26T12:00:00Z" })).facts[0]).toEqual({ label: "Until", value: "2026-11-26T12:00:00Z", time: true });
  });
  it("reads an ended drain as ended, never as active", () => {
    const ended = drainView(drain({ until: "2026-11-26T11:00:00Z", state: "ended" }));
    expect(ended.state).toBe("Drain ended · takes requests again");
    expect(ended.facts[0]).toEqual({ label: "Ended at", value: "2026-11-26T11:00:00Z", time: true });
  });
  it("keeps a time-limited drain's end when it is edited, unless another end is chosen", () => {
    const limited = drain({ until: "2026-11-26T12:00:00Z" });
    expect(drainEndDefault(limited)).toBe("keep");
    expect(drainEndDefault(drain())).toBe("none");
    expect(drainEndDefault(null)).toBe("none");
    expect(drainEndDefault(drain({ until: "2026-11-26T09:00:00Z", state: "ended" }))).toBe("none");
    expect(drainRequestUntil("keep", "", limited, "2026-11-26T10:00:00Z")).toBe("2026-11-26T12:00:00Z");
    expect(drainRequestUntil("hours", "3", limited, "2026-11-26T10:00:00Z")).toBe("2026-11-26T13:00:00.000Z");
    expect(drainRequestUntil("none", "3", limited, "2026-11-26T10:00:00Z")).toBeNull();
  });
  it("times a drain from the gateway's clock", () => {
    expect(drainUntil("2026-11-26T10:00:00Z", "")).toBeNull();
    expect(drainUntil("2026-11-26T10:00:00Z", "2")).toBe("2026-11-26T12:00:00.000Z");
  });
});

describe("drain sections", () => {
  it("shows a route drained through its connection, with its reason as text", () => {
    const path = deploymentDrainPath("d1");
    const html = markup(<ActionProvider><RouteDrain id="d1" name="Route" writable={false} /></ActionProvider>, [[path, { drain: null, connection: { id: "c1", name: "Primary <b>", drain: drain({ reason: "<script>x</script>" }) }, drained: true, as_of: "2026-11-26T10:00:41Z" }]]);
    expect(html).toContain("Not drained");
    expect(html).toContain("Drained through its connection Primary &lt;b&gt;");
    expect(html).toContain("&lt;script&gt;x&lt;/script&gt;");
    expect(html).not.toContain("<script>");
    expect(html).toContain("This route takes no new requests now.");
    expect(html).not.toContain("Drain route…");
  });
  it("offers an admin the drain's actions and counts the routes a connection drain takes out", () => {
    const path = connectionDrainPath("c1");
    const html = markup(<ActionProvider><ConnectionDrainPanel id="c1" name="Primary" writable /></ActionProvider>, [[path, { drain: drain({ until: "2026-11-26T09:00:00Z", state: "ended" }), routes: 3, as_of: "2026-11-26T10:00:41Z" }]]);
    expect(html).toContain("Drain ended · takes requests again");
    expect(html).toContain("Draining it would take out 3 enabled routes on this connection.");
    expect(html).toContain("Drain connection…");
    expect(html).toContain("Clear ended drain");
    // Both panels wrap their content in a Stack instead of an unspaced fragment.
    expect(html).toMatch(/^<div[^>]*--flex-gap:/);
    const routeHtml = markup(<ActionProvider><RouteDrain id="d1" name="Route" writable={false} /></ActionProvider>, [[deploymentDrainPath("d1"), { drain: null, connection: { id: "c1", name: "Primary", drain: null }, drained: false, as_of: "2026-11-26T10:00:41Z" }]]);
    expect(routeHtml).toMatch(/^<div[^>]*--flex-gap:/);
  });
  it("opens a Clear ended drain confirmation dialog with matching title, copy, and button", async () => {
    const path = connectionDrainPath("c1");
    const fetch = vi.fn().mockImplementation((_url: string, init?: RequestInit) => Promise.resolve(init?.method === "DELETE" ? new Response(null, { status: 204 }) : Response.json({ drain: drain({ until: "2026-11-26T09:00:00Z", state: "ended" }), routes: 3, as_of: "2026-11-26T10:00:41Z" })));
    vi.stubGlobal("fetch", fetch);
    const user = userEvent.setup();
    render(<QueryClientProvider client={testClient()}><ActionProvider><ConnectionDrainPanel id="c1" name="Primary" writable /></ActionProvider></QueryClientProvider>);
    await user.click(await screen.findByRole("button", { name: "Clear ended drain" }));
    const dialog = await screen.findByRole("dialog", { name: "Clear ended drain · Primary" });
    expect(dialog.textContent).not.toContain("takes new requests again at once");
    expect(dialog.textContent).toContain("already takes new requests");
    const submit = within(dialog).getByRole("button", { name: "Clear ended drain" });
    await user.click(submit);
    await waitFor(() => expect(fetch.mock.calls.some(([p, i]) => p === path && (i as RequestInit | undefined)?.method === "DELETE")).toBe(true));
  });
});
