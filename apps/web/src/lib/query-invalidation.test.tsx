// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { api, platformPath, wsPath } from "./api";
import { applyInvalidation, invalidateApiPaths, invalidationForWritePath, resolveInvalidation } from "./query-invalidation";
import { ActionProvider, Button, useAction } from "../components/ui";

const retainedClient = () => new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity, gcTime: Infinity } } });

beforeEach(() => { document.cookie = "omg_csrf=test-csrf; Path=/"; });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe("scoped React Query invalidation", () => {
  it("invalidates matching API path prefixes without touching unrelated queries or session", async () => {
    const client = retainedClient();
    const filesKey = ["api", "scope", `${wsPath("ws1")}/files?limit=50`];
    const keysKey = ["api", "scope", `${wsPath("ws1")}/keys?limit=50`];
    const otherWsFilesKey = ["api", "scope", `${wsPath("ws2")}/files?limit=50`];
    const sessionKey = ["session"];
    for (const key of [filesKey, keysKey, otherWsFilesKey, sessionKey]) client.setQueryData(key, { ok: true });

    await invalidateApiPaths(client, [`${wsPath("ws1")}/files`]);

    expect(client.getQueryState(filesKey)?.isInvalidated).toBe(true);
    expect(client.getQueryState(keysKey)?.isInvalidated).toBe(false);
    expect(client.getQueryState(otherWsFilesKey)?.isInvalidated).toBe(false);
    expect(client.getQueryState(sessionKey)?.isInvalidated).toBe(false);
  });

  it("derives session invalidation only for identity, workspace, membership, or general-branding writes", () => {
    expect(invalidationForWritePath(`${wsPath("ws1")}/files/f1`).session).toBe(false);
    expect(invalidationForWritePath(`${platformPath}/deployments/d1/prices`).session).toBe(false);
    expect(invalidationForWritePath(`${platformPath}/settings/email`).session).toBe(false);
    expect(invalidationForWritePath(`${platformPath}/alerts/webhooks/w1`).session).toBe(false);

    expect(invalidationForWritePath(`${platformPath}/settings/general`).session).toBe(true);
    expect(invalidationForWritePath(`${platformPath}/workspaces/ws1`).session).toBe(true);
    expect(invalidationForWritePath(`${wsPath("ws1")}/members`).session).toBe(true);
    expect(invalidationForWritePath("/api/v1/invitations/accept").session).toBe(true);
    expect(resolveInvalidation([`${wsPath("ws1")}`], { paths: [wsPath("ws1")], session: false })).toEqual({ paths: [wsPath("ws1")], session: false });
  });

  it("ActionDialog skips session invalidation for unrelated writes and preserves it for membership writes", async () => {
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(Response.json({ ok: true })));
    vi.stubGlobal("fetch", fetchMock);
    const client = retainedClient();
    const filesKey = ["api", "scope", `${wsPath("ws1")}/files?limit=50`];
    const modelsKey = ["api", "scope", `${platformPath}/models`, "choices"];
    const membersKey = ["api", "scope", `${wsPath("ws1")}/members?limit=50`];
    const sessionKey = ["session"];
    for (const key of [filesKey, modelsKey, membersKey, sessionKey]) client.setQueryData(key, { ok: true });

    function Harness() {
      const ask = useAction();
      return <>
        <Button onClick={() => ask({ title: "Delete file", submitLabel: "Delete", run: (_, signal) => api(`${wsPath("ws1")}/files/f1`, { method: "DELETE", signal }) })}>Delete file</Button>
        <Button onClick={() => ask({ title: "Remove member", submitLabel: "Remove", run: (_, signal) => api(`${wsPath("ws1")}/members/u1`, { method: "DELETE", signal }) })}>Remove member</Button>
      </>;
    }

    const user = userEvent.setup();
    render(<QueryClientProvider client={client}><ActionProvider><Harness /></ActionProvider></QueryClientProvider>);

    await user.click(screen.getByRole("button", { name: "Delete file" }));
    await user.click(await screen.findByRole("button", { name: "Delete" }));
    await waitFor(() => expect(client.getQueryState(filesKey)?.isInvalidated).toBe(true));
    expect(client.getQueryState(modelsKey)?.isInvalidated).toBe(false);
    expect(client.getQueryState(sessionKey)?.isInvalidated).toBe(false);

    await user.click(screen.getByRole("button", { name: "Remove member" }));
    await user.click(await screen.findByRole("button", { name: "Remove" }));
    await waitFor(() => expect(client.getQueryState(membersKey)?.isInvalidated).toBe(true));
    expect(client.getQueryState(sessionKey)?.isInvalidated).toBe(true);
    expect(client.getQueryState(modelsKey)?.isInvalidated).toBe(false);

    await applyInvalidation(client, { paths: [], session: false });
  });
});
