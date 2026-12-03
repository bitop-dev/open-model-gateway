// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { API, ApiError, api, apiUpload, captureApiWrites, platformPath, platformWorkspacePath, wsPath } from "./api";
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
    expect(resolveInvalidation([`${wsPath("ws1")}/members/u1`], { paths: [`${wsPath("ws1")}/members`] })).toEqual({ paths: [`${wsPath("ws1")}/members`], session: true });
  });

  it("covers access reviews, access requests, notifications, cross-user revocations, legal holds, and malformed segments", () => {
    const reviewDecision = invalidationForWritePath(`${API}/me/access-reviews/item-1/decision`);
    expect(reviewDecision.session).toBe(true);
    expect(reviewDecision.paths).toEqual(expect.arrayContaining([
      `${API}/me/access-reviews`,
      `${platformPath}/access-reviews`,
      `${platformPath}/users`,
      `${platformPath}/workspaces`,
      `${API}/workspaces`,
      `${platformPath}/key-safety`,
      `${API}/me/keys`,
      `${API}/me/notifications`,
    ]));

    const campaign = invalidationForWritePath(`${platformPath}/access-reviews/c1/close`);
    expect(campaign.paths).toEqual(expect.arrayContaining([`${API}/me/access-reviews`, `${API}/me/notifications`]));

    const withdraw = invalidationForWritePath(`${API}/me/access-requests/req-1/withdraw`);
    expect(withdraw.paths).toEqual(expect.arrayContaining([
      `${API}/me/access-requests`,
      `${API}/access-request-targets`,
      `${platformPath}/access-requests`,
      `${API}/workspaces`,
      `${API}/me/notifications`,
    ]));

    const platformApprove = invalidationForWritePath(`${platformPath}/access-requests/req-1/approve`);
    expect(platformApprove.paths).toEqual(expect.arrayContaining([
      `${API}/me/access-requests`,
      `${API}/access-request-targets`,
      `${API}/workspaces`,
      `${API}/me/models`,
      `${API}/me/notifications`,
    ]));

    const wsApprove = invalidationForWritePath(`${wsPath("ws1")}/access-requests/req-1/approve`);
    expect(wsApprove.paths).toEqual(expect.arrayContaining([
      `${wsPath("ws1")}/catalog`,
      `${wsPath("ws1")}/available-models`,
      `${wsPath("ws1")}/access`,
      `${API}/me/models`,
      `${wsPath("ws1")}/member-candidates`,
      `${platformWorkspacePath("ws1")}/members`,
      `${platformWorkspacePath("ws1")}/member-candidates`,
      `${platformPath}/workspaces`,
      `${platformPath}/users`,
    ]));

    expect(invalidationForWritePath(`${API}/me/notifications/n1/read`).paths).toEqual([`${API}/me/notifications`]);
    expect(invalidationForWritePath(`${wsPath("ws1")}/members/u2`).paths).toEqual(expect.arrayContaining([
      `${wsPath("ws1")}/keys`,
      `${wsPath("ws1")}/key-safety`,
      `${platformPath}/key-safety`,
      `${platformPath}/users`,
      `${API}/me/keys`,
    ]));
    expect(invalidationForWritePath(`${platformPath}/users/u2/suspend`).paths).toEqual(expect.arrayContaining([
      `${API}/workspaces`,
      `${platformPath}/key-safety`,
    ]));
    expect(invalidationForWritePath(`${platformPath}/oidc/mappings/m1`).paths).toEqual(expect.arrayContaining([
      `${platformPath}/settings/sign-in`,
      `${platformPath}/workspaces`,
      `${API}/workspaces`,
      `${platformPath}/key-safety`,
    ]));
    expect(invalidationForWritePath(`${platformPath}/legal-holds`).paths).toEqual(expect.arrayContaining([
      `${platformPath}/legal-holds`,
      `${platformPath}/users`,
      `${platformPath}/workspaces`,
    ]));
    expect(invalidationForWritePath(`${wsPath("ws1")}/files/f1`).paths).toEqual(expect.arrayContaining([
      `${wsPath("ws1")}/files`,
      `${wsPath("ws1")}/policy`,
      `${platformWorkspacePath("ws1")}/policy`,
      `${wsPath("ws1")}/usage`,
      `${platformPath}/usage`,
    ]));
    expect(() => invalidationForWritePath(`${API}/workspaces/%E0%A4%A/keys`)).not.toThrow();
  });

  it("apiUpload dispatches omg:unauthorized on 401, rejects non-JSON 2xx, and notifies write listeners", async () => {
    const unauthorized = vi.fn();
    window.addEventListener("omg:unauthorized", unauthorized);
    try {
      vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(new Response("", { status: 401 })));
      await expect(apiUpload(`${wsPath("ws1")}/files`, { method: "POST", body: new FormData() })).rejects.toBeInstanceOf(ApiError);
      expect(unauthorized).toHaveBeenCalledTimes(1);

      vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(new Response("not-json", { status: 200 })));
      await expect(apiUpload(`${wsPath("ws1")}/files`, { method: "POST", body: new FormData() })).rejects.toMatchObject({ code: "invalid_response" });

      vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(Response.json({ id: "f1" })));
      const { paths } = await captureApiWrites(() => apiUpload(`${wsPath("ws1")}/files`, { method: "POST", body: new FormData() }));
      expect(paths).toEqual([`${wsPath("ws1")}/files`]);
    } finally {
      window.removeEventListener("omg:unauthorized", unauthorized);
    }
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
