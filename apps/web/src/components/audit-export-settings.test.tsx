// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClientProvider } from "@tanstack/react-query";
import { abortRequests } from "../lib/api";
import { AuditExportSettingsPage, exportErrors, type AuditExportStatus } from "../pages/settings/audit-export";
import { admin, auditor, markup, testClient } from "../lib/test-fixtures";
import { toast } from "./ui/toast/toast";

beforeEach(() => { document.cookie = "omg_csrf=test-csrf; Path=/"; });
afterEach(() => { cleanup(); abortRequests(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const path = "/api/v1/platform/settings/audit-export";
const status = (s: Partial<AuditExportStatus>): AuditExportStatus => ({
  configured: true, transport: "webhook", enabled: true, enabled_at: "2026-10-14T00:00:00Z", destination_host: "siem.example.org", schema: "omg.audit.v1",
  queued: 0, oldest_queued_at: null, last_success_at: "2026-10-14T01:00:00Z", last_error: null, last_error_at: null, retrying: false, next_attempt_at: null, delivered_total: "1200", next_seq: "1201", last_heartbeat_at: null, ...s,
});

describe("Admin › Settings › Audit export (#106)", () => {
  it("is read-only: the destination is the operator's, with no fields to change", () => {
    const html = markup(<AuditExportSettingsPage session={admin} />, [[path, status({})]]);
    expect(html).toContain("siem.example.org");
    expect(html).toContain("Delivering");
    expect(html).toContain("Send test delivery");
    expect(html).not.toMatch(/<input|<select|<textarea/);
  });
  it("auditors see the status without the test button", () => {
    const html = markup(<AuditExportSettingsPage session={auditor} />, [[path, status({})]]);
    expect(html).toContain("siem.example.org");
    expect(html).not.toContain("Send test delivery");
  });
  it("explains a failing receiver and that nothing is dropped", () => {
    const html = markup(<AuditExportSettingsPage session={admin} />, [[path, status({ retrying: true, last_error: "http_5xx", last_error_at: "2026-10-14T02:00:00Z", queued: 42 })]]);
    expect(html).toContain("Retrying");
    expect(html).toContain("none are dropped");
    expect(html).toContain("42 events");
  });
  it("shows the sequence counter and heartbeat receivers check for gaps (#174)", () => {
    const html = markup(<AuditExportSettingsPage session={admin} />, [[path, status({ last_heartbeat_at: "2026-10-14T03:00:00Z" })]]);
    expect(html).toContain("Next sequence number");
    expect(html).toContain("1,201");
    expect(html).toContain("Last heartbeat");
    expect(markup(<AuditExportSettingsPage session={admin} />, [[path, status({})]])).toContain("None yet");
  });
  it("shows the transport (#107)", () => {
    const webhook = markup(<AuditExportSettingsPage session={admin} />, [[path, status({})]]);
    expect(webhook).toContain("Transport");
    expect(webhook).toContain("HTTPS webhook");
    expect(webhook).toContain("signed HTTPS deliveries, syslog over TLS or OpenTelemetry (OTLP) logs");
    const syslog = markup(<AuditExportSettingsPage session={admin} />, [[path, status({ transport: "syslog", retrying: true, last_error: "tls", last_error_at: "2026-10-14T02:00:00Z" })]]);
    expect(syslog).toContain("Syslog over TLS");
    expect(syslog).toContain("TLS handshake with the receiver failed");
  });
  it("shows an OTLP collector and explains refused records (#108)", () => {
    const html = markup(<AuditExportSettingsPage session={admin} />, [[path, status({ transport: "otlp", destination_host: "collector.example.org", last_error: "otlp_rejected", last_error_at: "2026-10-14T02:00:00Z" })]]);
    expect(html).toContain("OpenTelemetry (OTLP)");
    expect(html).toContain("The collector refused some events; they were not retried. Receivers see the gap.");
    expect(html).toContain("Collector refusing events");
    expect(html).not.toContain(">Delivering<");
    expect(html).not.toContain("Deliveries are failing");
    expect(exportErrors.otlp_rejected).toBe("The collector refused some events; they were not retried. Receivers see the gap.");
  });
  it("names the operator settings when not set up", () => {
    const html = markup(<AuditExportSettingsPage session={admin} />, [[path, status({ configured: false, transport: null, enabled: false, destination_host: null })]]);
    expect(html).toContain("GATEWAY_AUDIT_WEBHOOK_URL");
    expect(html).toContain("GATEWAY_AUDIT_SYSLOG_URL");
    expect(html).toContain("GATEWAY_AUDIT_OTLP_URL");
    expect(html).not.toContain("Send test delivery");
  });
  it("formats 64-bit integer counters exactly without Number() precision loss", () => {
    const html = markup(<AuditExportSettingsPage session={admin} />, [[path, status({ delivered_total: "9007199254740993", next_seq: "18446744073709551615" })]]);
    expect(html).toContain("9,007,199,254,740,993 events");
    expect(html).toContain("18,446,744,073,709,551,615");
  });
  it("refreshes status after a test delivery and aborts cleanly on unmount without toasting", async () => {
    let gets = 0;
    const fetch = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (init?.method === "POST" && url === `${path}/test`) return Promise.resolve(Response.json({ ok: true, error: null }));
      gets += 1;
      return Promise.resolve(Response.json(status({ delivered_total: String(1200 + gets) })));
    });
    vi.stubGlobal("fetch", fetch);
    const successSpy = vi.spyOn(toast, "success");
    const errorSpy = vi.spyOn(toast, "error");
    const user = userEvent.setup();
    render(<QueryClientProvider client={testClient()}><AuditExportSettingsPage session={admin} /></QueryClientProvider>);
    await screen.findByText("1,201 events");
    await user.click(screen.getByRole("button", { name: /Send test delivery/ }));
    await waitFor(() => expect(gets).toBeGreaterThanOrEqual(2));
    expect(await screen.findByText("1,202 events")).toBeTruthy();
    expect(successSpy).toHaveBeenCalledTimes(1);
    cleanup();
    // Unmounting while a test delivery is in flight aborts it and skips post-unmount toasts.
    successSpy.mockClear(); errorSpy.mockClear();
    let testSignal: AbortSignal | undefined;
    let resolveTest!: (r: Response) => void;
    const slowFetch = vi.fn().mockImplementation((url: string, init?: RequestInit) => {
      if (init?.method === "POST" && url === `${path}/test`) {
        testSignal = init.signal ?? undefined;
        return new Promise<Response>(resolve => { resolveTest = resolve; });
      }
      return Promise.resolve(Response.json(status({})));
    });
    vi.stubGlobal("fetch", slowFetch);
    const { unmount } = render(<QueryClientProvider client={testClient()}><AuditExportSettingsPage session={admin} /></QueryClientProvider>);
    await user.click(await screen.findByRole("button", { name: /Send test delivery/ }));
    await waitFor(() => expect(testSignal).toBeDefined());
    expect(testSignal?.aborted).toBe(false);
    unmount();
    expect(testSignal?.aborted).toBe(true);
    resolveTest(Response.json({ ok: true, error: null }));
    await Promise.resolve();
    expect(successSpy).not.toHaveBeenCalled();
    expect(errorSpy).not.toHaveBeenCalled();
  });
});
