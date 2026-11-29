import { expect, test, type Page } from "@playwright/test";
import { api, expectNoCspViolations, signIn } from "./helpers";
import { UPSTREAM_URL } from "./stack.mjs";

// Real signed OIDC, gateway, disposable database and built SPA (#51). A
// Platform Admin allows PDF documents on a route of a connection whose wire
// carries them from the route's menu, reads it back and turns it off; a
// route of a connection that cannot carry them offers no such action.
test.afterEach(expectNoCspViolations);

async function create(page: Page, path: string, body: unknown) {
  const response = await api(page, "POST", path, body);
  expect(response.status(), `${path}: ${await response.text()}`).toBe(200);
  return (await response.json()).id as string;
}

async function route(page: Page, name: string, connection: object) {
  const provider = await create(page, "/platform/providers", { name, ...connection });
  const model = await create(page, "/platform/models", { public_name: `documents/${name}`, display_name: name, enabled: true, supported_protocols: ["chat_completions"] });
  const deployment = await create(page, "/platform/deployments", { model_id: model, provider_connection_id: provider, upstream_model: name, enabled: false });
  return { model, deployment };
}

async function documentInput(page: Page, deployment: string) {
  const response = await api(page, "GET", `/platform/deployments/${deployment}`);
  expect(response.status()).toBe(200);
  return (await response.json()).document_input as boolean;
}

test("an admin allows and turns off PDF documents on a route from its menu", async ({ browser }) => {
  const { context, page } = await signIn(browser, "operator");
  try {
    const name = `pdf-${Date.now()}`;
    const fixture = await route(page, name, { provider: "anthropic", credential_ref: "env:OMG_BROWSER_UNUSED_ANTHROPIC", enabled: false });
    await page.goto(`/admin/models/${fixture.model}?tab=routes`);
    const table = page.getByRole("table", { name: `Routes for ${name}` });
    const actions = table.getByRole("button", { name: `Actions for route ${name}`, exact: true });
    await actions.click();
    await page.getByRole("menuitem", { name: "Allow PDF documents…", exact: true }).click();
    const allow = page.getByRole("dialog");
    await expect(allow).toContainText("bills them as input tokens");
    await expect(allow).toContainText("guardrails");
    await allow.getByRole("button", { name: "Allow", exact: true }).click();
    await expect(allow).toBeHidden();
    await expect.poll(() => documentInput(page, fixture.deployment)).toBe(true);
    // The menu now offers turning it off, which says what changes.
    await actions.click();
    await page.getByRole("menuitem", { name: "Turn off PDF documents…", exact: true }).click();
    const off = page.getByRole("dialog");
    await expect(off).toContainText("Requests with PDF documents will no longer use this route.");
    await off.getByRole("button", { name: "Turn off", exact: true }).click();
    await expect(off).toBeHidden();
    await expect.poll(() => documentInput(page, fixture.deployment)).toBe(false);
    // Audit names the change in words.
    await page.goto("/admin/audit");
    await expect(page.getByText("Changed route PDF documents", { exact: true }).first()).toBeVisible();
  } finally {
    await context.close();
  }
});

test("a route whose connection cannot carry PDFs offers no PDF action", async ({ browser }) => {
  const { context, page } = await signIn(browser, "operator");
  try {
    const name = `nopdf-${Date.now()}`;
    const fixture = await route(page, name, { provider: "openai_compatible", credential_ref: "none", endpoint: UPSTREAM_URL, enabled: true });
    await page.goto(`/admin/models/${fixture.model}?tab=routes`);
    const table = page.getByRole("table", { name: `Routes for ${name}` });
    await table.getByRole("button", { name: `Actions for route ${name}`, exact: true }).click();
    await expect(page.getByRole("menuitem", { name: "Allow image input…", exact: true })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "Allow PDF documents…", exact: true })).toHaveCount(0);
  } finally {
    await context.close();
  }
});
