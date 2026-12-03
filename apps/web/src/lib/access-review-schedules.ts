/*
 * Access review schedules (#481): a campaign template that starts an
 * ordinary access review each period (docs/management-api.md "Schedules
 * (#481)"). Periods start at 00:00 UTC on the start day, or on the month's
 * last day when the start day is past its end. Platform Admins manage
 * schedules; Platform Auditors read them.
 */
import { platformPath } from "./api";
import { isRealUtcDate } from "./permissions";
import type { ReviewSubject } from "./access-reviews";

export type Cadence = "monthly" | "quarterly" | "yearly";
export type SkipReason = "previous_open" | "open_limit" | "empty" | "too_large" | "changed";
export type ScheduleRun = { id: string; period_at: string; ran_at: string; outcome: "started" | "skipped"; reason: SkipReason | null; campaign_id: string | null };
export type ScheduleCampaign = { id: string; name: string; created_at: string; due_at: string; closed_at: string | null };
export type ReviewSchedule = {
  id: string; name: string; subjects: ReviewSubject[]; workspace_ids: string[]; open_days: number;
  cadence: Cadence; start_day: number; start_month: number | null;
  created_by: string; created_at: string; updated_at: string;
  /** Null while active; the next period start is then `next_run_at` (null while paused). */
  paused_at: string | null; next_run_at: string | null;
  last_run: ScheduleRun | null; last_campaign: ScheduleCampaign | null;
};

export const schedulesPath = `${platformPath}/access-review-schedules`;
export const schedulePath = (id: string) => `${schedulesPath}/${encodeURIComponent(id)}`;

export const cadenceLabels: Record<Cadence, string> = { monthly: "Monthly", quarterly: "Quarterly", yearly: "Yearly" };
export const monthNames = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"] as const;
const validMonth = (month: number | null | undefined): number | undefined =>
  typeof month === "number" && Number.isInteger(month) && month >= 1 && month <= 12 ? month : undefined;
const quarterMonths = (start: number) => {
  const month = validMonth(start);
  if (month === undefined) return undefined;
  return [0, 3, 6, 9].map(i => monthNames[(month - 1 + i) % 12]!.slice(0, 3)).join(", ");
};

/** "Monthly on day 1", "Quarterly on day 31 of Feb, May, Aug, Nov", "Yearly on 15 November", in UTC. */
export function cadenceText(s: Pick<ReviewSchedule, "cadence" | "start_day" | "start_month">): string {
  const day = s.start_day, month = validMonth(s.start_month ?? 1);
  let text: string;
  if (s.cadence === "monthly") text = `Monthly on day ${day}`;
  else if (s.cadence === "quarterly") {
    const months = month !== undefined ? quarterMonths(month) : undefined;
    text = months ? `Quarterly on day ${day} of ${months}` : `Quarterly on day ${day}`;
  } else {
    const monthName = month !== undefined ? monthNames[month - 1] : undefined;
    text = monthName ? `Yearly on ${day} ${monthName}` : `Yearly on day ${day}`;
  }
  return day > 28 ? `${text} (or the month's last day)` : text;
}

export const skipReasonLabels: Record<SkipReason, string> = {
  previous_open: "the previous review was still open",
  open_limit: "20 reviews were open",
  empty: "nothing matched",
  too_large: "over 5,000 items",
  changed: "access changed during the snapshot",
};
export function lastRunText(run: ScheduleRun | null): string {
  if (!run) return "Not run yet";
  return run.outcome === "started" ? "Started a review" : `Skipped: ${skipReasonLabels[run.reason ?? "empty"]}`;
}

/** A period start or run time as its UTC date ("1 Dec 2026 UTC"): periods are defined in UTC, so the viewer's time zone never moves the day. Invalid values are returned as given. */
export function utcDate(iso: string): string {
  const datePrefix = /^(\d{4}-\d{2}-\d{2})(?:$|[TtZz\s])/.exec(iso)?.[1];
  if (datePrefix && !isRealUtcDate(datePrefix)) return iso;
  const d = new Date(iso);
  if (!Number.isFinite(d.getTime())) return iso;
  const month = monthNames[d.getUTCMonth()];
  if (!month) return iso;
  return `${d.getUTCDate()} ${month.slice(0, 3)} ${d.getUTCFullYear()} UTC`;
}

/** At most 100 characters (Unicode code points, as the server counts), not blank, no control characters (C0, DEL or C1), as the server checks. */
export function scheduleNameError(value: string): string | undefined {
  if (!value.trim()) return "Enter a name.";
  if (/[\u0000-\u001f\u007f-\u009f]/.test(value)) return "Remove control characters from the name.";
  if (Array.from(value).length > 100) return "Use at most 100 characters.";
  return undefined;
}

/** The schedule's state for its badge. */
export const scheduleState = (s: ReviewSchedule) => s.paused_at ? "paused" as const : "active" as const;

/** The calendar part of a create or change body: monthly takes no start month. */
export function calendarBody(values: { cadence?: string; start_day?: string; start_month?: string }) {
  const cadence = (values.cadence ?? "monthly") as Cadence;
  return { cadence, start_day: Number(values.start_day), start_month: cadence === "monthly" ? null : Number(values.start_month) };
}
