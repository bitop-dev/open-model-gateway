/*
 * One request on its own page (the replacement for OpenRouter's drawer):
 * "Back to Logs" and previous/next within the list's filters (j/k), tiles for
 * cost (or what's on hold), tokens, latency, time to first token / generation
 * time and attempts, copyable IDs, the finish reason, the client session (a
 * link to the session's page) and app, the data policy of the route that
 * served it (the current setting, not a record of the request), and a
 * timeline of every upstream attempt with its route, provider, status, finish
 * reason, error code, latency, time to first token, tokens, cost and the
 * failover reason. Metadata only; prompts and responses are never stored.
 *
 * Used in a workspace (Workspace › Logs) and on Admin (Usage & spend › Logs,
 * Team/Project requests only). Privacy is the server's: members open only
 * their own keys' requests, workspace admins everyone's, personal workspaces
 * only their owner; Admin never opens a personal workspace's request.
 */
import { DetailTime } from "../components/templates/when";
import { useEffect, type ReactNode } from "react";
import { FileQuestion } from "lucide-react";
import { ApiError, platformPath, wsPath, type Session } from "../lib/api";
import { formatUsd } from "../lib/governance";
import { Money } from "../components/templates/money";
import { costText, countText, videoOutputText, guardrailActionLabels, outputActionLabels, type GuardrailDecision, type GuardrailRequest, dataPolicyOf, finishReasonLabel, jobStateTone, jobText, type JobDetail, latencyText, logPaths, logsSearch, requestFilters, requestQuery, requestStatusLabel, requestStatusTone, requestTarget, servedModel, sessionTarget, timelineStatus, tokensText, tpsText, unresolvedText, workloadText, modalityText, realtimeResponseState, realtimeStatusLabel, type LogsScope, type RealtimeResponse, type RequestAttempt, type RequestDetail, type RequestPage } from "../lib/requests";
import { kindLabel } from "../lib/guardrails";
import type { DashboardSearch } from "../lib/permissions";
import { Button, ErrorNotice, Stack, useAction, useApi } from "../components/ui";
import { canResolveRealtime, canSettleRealtimeSession, realtimeResolveAction, realtimeSessionAction } from "../lib/realtime-resolution";
import { EmptyState } from "../components/ui/empty-state/empty-state";
import { ResourceLink, useDashboardNavigation } from "../components/navigation-link";
import { useResourceName } from "../components/layout/breadcrumbs";
import { LabIcon, ProviderIcon, WithIcon } from "../components/provider-icon";
import { BackLink } from "../components/templates/form-page";
import { CopyId, shortId } from "../components/templates/copy-id";
import { UpstreamModel } from "../components/templates/upstream-model";
import { DataPolicyBadge } from "../components/templates/data-policy-badge";
import { PrevNext } from "../components/templates/prev-next";
import { StatTile, StatTileGrid } from "../components/templates/stat-tile";
import { Timeline, type TimelineItem } from "../components/templates/timeline";
import { StatusBadge } from "../components/ui/badge/badge";
import { Card } from "../components/ui/card/card";
import { Table, Td, Tr } from "../components/ui/table/table";
import { DescriptionList } from "../components/ui/description-list/description-list";
import { PageHeader } from "../components/templates/page-header";
import { Time } from "../components/ui/time/time";
import type { Scope } from "./workspace";
import s from "./shared.module.css";

const stateLabel = (state: string) => state === "started" ? "In progress" : requestStatusLabel(state);
export function attemptItem(a: RequestAttempt, attempts: RequestAttempt[], workload?: string): TimelineItem {
  const previous = attempts.find(x => x.attempt_number === a.attempt_number - 1);
  const reason = unresolvedText(a.cost_microusd === null ? a.unresolved_reason : null);
  return {
    id: a.execution_id, status: timelineStatus(a.state), durationMs: a.latency_ms,
    title: <WithIcon icon={<ProviderIcon profile={a.connection.provider} size="sm" />}>{a.connection.name} · <UpstreamModel row={{ upstream_model: a.deployment.upstream_model, reported_upstream_model: a.reported_upstream_model }} showRoute /></WithIcon>,
    marker: a.attempt_number > 1 ? "Fallback" : undefined, markerTone: "warning",
    meta: <>{stateLabel(a.state)}{a.finish_reason && a.finish_reason !== "error" ? <> · {finishReasonLabel(a.finish_reason)}</> : null}{a.error_code ? <> · <code className={s.mono}>{a.error_code}</code></> : null} · {tokensText(a.input_tokens, a.output_tokens, a.workload_kind ?? workload)} · {costText(a.cost_microusd, a.held_microusd)}</>,
    detail: <Stack gap={1}>
      {(a.time_to_first_token_ms != null || a.generation_ms != null) && <span>{a.time_to_first_token_ms != null ? `First token after ${latencyText(a.time_to_first_token_ms)} · ` : ""}{a.generation_ms != null ? `Generation ${latencyText(a.generation_ms)}` : ""}{attemptSpeed(a) ? ` · ${attemptSpeed(a)}` : ""}</span>}
      {(a.cached_input_tokens != null || a.reasoning_tokens != null) && <span className={s.muted}>{a.cached_input_tokens != null ? `${countText(a.cached_input_tokens)} cached input tokens` : ""}{a.cached_input_tokens != null && a.reasoning_tokens != null ? " · " : ""}{a.reasoning_tokens != null ? `${countText(a.reasoning_tokens)} reasoning tokens` : ""}</span>}
      {a.attempt_number > 1 && <span>Tried after attempt {a.attempt_number - 1}{previous ? ` (${previous.connection.name})` : ""} ended{a.failover_reason ? <> with <code className={s.mono}>{a.failover_reason}</code></> : ""}.</span>}
      {reason && <span className={s.muted}>Cost unknown: {reason}.</span>}
      <span className={s.muted}>Attempt ID <CopyId value={a.execution_id} label={`attempt ${a.attempt_number} ID`} /> · Started <DetailTime value={a.started_at} fallback={a.started_at} /></span>
    </Stack>,
  };
}

/** One realtime response: status, per-modality usage, its value (or retained hold) and duration; `resolve` offers a Platform Admin the evidence dialog for an unknown one. */
export function realtimeResponseItem(r: RealtimeResponse, cached: (a: string | null, b: string | null) => string | null, resolve?: (r: RealtimeResponse, opener: HTMLElement) => void): TimelineItem {
  return {
    id: String(r.sequence), status: timelineStatus(realtimeResponseState(r)), durationMs: r.duration_ms,
    title: <>Response {r.sequence}</>,
    meta: <>{r.status ? realtimeStatusLabel(r.status) : r.state === "pending" ? "In progress" : "No usage reported"} · {costText(r.cost_microusd, r.held_microusd)}</>,
    detail: <Stack gap={1}>
      <span>Input: {modalityText(r.input_text_tokens, r.input_audio_tokens, cached(r.cached_text_tokens, r.cached_audio_tokens))}</span>
      <span>Output: {modalityText(r.output_text_tokens, r.output_audio_tokens)}</span>
      {r.cost_microusd === null && <span className={s.muted}>Cost unknown: {r.unbounded_cost ? "the usage could not be priced or exceeded the window" : "no usage was reported"}; the response's budget window stays on hold.</span>}
      {resolve && <span><Button size="sm" variant="secondary" aria-label={`Resolve response ${r.sequence}`} onClick={e => resolve(r, e.currentTarget)}>Resolve with evidence</Button></span>}
    </Stack>,
  };
}
const cachedSum = (a: string | null, b: string | null) => a != null && b != null && /^\d+$/.test(a) && /^\d+$/.test(b) ? (BigInt(a) + BigInt(b)).toString() : null;

/** Output tokens per second after the first token (as the server computes it for successful generation). */
function attemptSpeed(a: RequestAttempt): string | undefined {
  if (a.state !== "succeeded" || a.generation_ms == null || a.output_tokens == null || !/^\d+$/.test(a.output_tokens) || (a.workload_kind && a.workload_kind !== "generation")) return;
  const ms = a.generation_ms - (a.time_to_first_token_ms ?? 0); if (ms <= 0) return;
  const hundredths = (BigInt(a.output_tokens) * 100_000n) / BigInt(ms);
  return tpsText(`${hundredths / 100n}.${String(hundredths % 100n).padStart(2, "0")}`);
}
const FULL_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** A short id as shown in lists (8+ hex characters, optional dashes) that the list search can resolve. */
export const isShortRequestId = (id: string) => !FULL_ID.test(id) && /^[0-9a-f][0-9a-f-]{7,35}$/i.test(id);
/** The longest window the requests list allows (93 days), so a short id from an older list still resolves. */
export function shortIdLookup(id: string, now = Date.now()) {
  const day = 86_400_000, iso = (t: number) => new Date(t).toISOString().slice(0, 10);
  return new URLSearchParams({ q: id.toLowerCase(), start_date: iso(now - 92 * day), end_date: iso(now + day), limit: "2" });
}

/** Same not-found state as the key page: plain words, Back to Logs, no previous/next. */
function RequestNotFound({ scope, back }: { scope: LogsScope; back: { label: string; search: DashboardSearch } }) {
  const description = scope.kind === "platform" ? "Admin shows team and project requests only; personal workspaces never appear here." : scope.workspace.kind === "personal" ? "Only the owner sees requests in a personal workspace." : scope.workspace.capabilities.view_all_activity ? "Check the ID; it may belong to another workspace." : "Members see only requests made with their own keys.";
  return <Stack gap={6} className={s.page}>
    <PageHeader title="Request not found" breadcrumbs={<BackLink {...back} />} />
    <EmptyState icon={<FileQuestion />} titleAs="h2" title="This request doesn't exist or you can't see it" description={description}
      action={<Button variant="secondary" render={<ResourceLink search={back.search} />}>Back to Logs</Button>} />
  </Stack>;
}

/** `/requests/3cbfb500`: resolves a unique short id to the full one; otherwise the not-found state. */
export function RequestDetailPage({ session, workspace, id }: Scope & { id: string }) {
  return <RequestRoute session={session} scope={{ kind: "workspace", workspace }} id={id} />;
}
/** Admin › Logs › request (Team/Project requests only). */
export function PlatformRequestDetailPage({ session, id }: { session: Session; id: string }) {
  return <RequestRoute session={session} scope={{ kind: "platform" }} id={id} />;
}
const scopeFilters = (scope: LogsScope, search: DashboardSearch) => requestFilters(scope.kind === "platform" ? search : { ...search, workspace_id: undefined });
function RequestRoute({ session, scope, id }: { session: Session; scope: LogsScope; id: string }) {
  const nav = useDashboardNavigation(), search: DashboardSearch = nav?.search ?? requestTarget(scope, id, {});
  const short = isShortRequestId(id), full = FULL_ID.test(id);
  const lookup = useApi<RequestPage>(`${logPaths(scope).requests}?${shortIdLookup(id)}`, short);
  const match = lookup.data?.data.length === 1 ? lookup.data.data[0]!.root_request_id : undefined;
  useEffect(() => { if (match && nav) nav.navigate({ ...search, record: match }); }, [match]); // eslint-disable-line react-hooks/exhaustive-deps
  const back = { label: "Logs", search: logsSearch(scope, scopeFilters(scope, search), "requests", { cols: search.cols, density: search.density }) };
  if (full) return <RequestDetail session={session} scope={scope} id={id} />;
  if (short && (lookup.isPending || match)) return <p role="status">Finding request {id}…</p>;
  if (short && lookup.isError && !(lookup.error instanceof ApiError && [400, 403, 404].includes(lookup.error.status))) return <ErrorNotice error={lookup.error} retry={() => void lookup.refetch()} />;
  return <RequestNotFound scope={scope} back={back} />;
}

/** The request's guardrail decisions (#840): rule, outcome and a count of distinct matched values. No text is kept. */
export function GuardrailDecisions({ decisions }: { decisions: GuardrailDecision[] }) {
  const categories: Record<string, string> = { secret: "Secrets", custom: "Custom patterns", personal_data: "Personal data", moderation: "Moderation", prompt_injection: "Prompt injection" };
  const layers: Record<string, string> = { type_default: "Workspace-type default", workspace_override: "Platform override", workspace_local: "Workspace's own rule" };
  // A not-readable input decision let its request through only when no input decision refused it.
  const refusedInput = decisions.some(d => d.stage !== "output" && d.refused);
  const outcomeNote = (d: GuardrailDecision) => {
    if (d.refused) return d.stage === "output" ? (d.action === "stopped" ? "Stopped the response" : "Withheld the response") : "Refused the request";
    if (d.stage === "output") return d.action === "skipped" ? "Not read: past the size checked, the gateway was busy, or a provider-run batch's results" : null;
    return d.action === "skipped" && !refusedInput ? "Let through unread" : null;
  };
  return <Card title="Guardrail decisions" titleAs="h2" description="What each rule decided on the input, and on the response it delivered. Findings count distinct matched values; the matched text is never kept or shown." flush>
    <Table caption="Guardrail decisions" stack columns={["Outcome", "Checked", "Looked for", "Rule", { label: "Findings", numeric: true }]}>{decisions.map((d, i) => {
      const note = outcomeNote(d);
      return <Tr key={`${d.rule_id}:${d.stage}:${d.category}:${i}`}>
        <Td><StatusBadge size="sm" tone={d.action === "blocked" || d.action === "stopped" || d.refused ? "danger" : d.action === "monitored" ? "info" : "warning"}>{d.stage === "output" ? outputActionLabels[d.action] ?? d.action : guardrailActionLabels[d.action] ?? d.action}</StatusBadge>{note && <span className={s.secondary}>{note}</span>}</Td>
        <Td>{d.stage === "output" ? "Response" : "Input"}</Td>
        <Td>{categories[d.category] ?? d.category}{d.kind ? ` · ${kindLabel(d.kind)}` : ""}</Td>
        <Td><span className={s.primary}>{layers[d.layer] ?? d.layer}</span><span className={s.secondary}>Revision {d.revision} · <code title={d.rule_id}>{shortId(d.rule_id)}</code></span></Td>
        <Td numeric>{d.action === "monitored" || d.action === "redacted" || d.action === "blocked" || d.action === "stopped" ? d.count : "—"}</Td>
      </Tr>;
    })}</Table>
  </Card>;
}
/** The guardrail detector calls a request made (#843): each its own request, billed to the same key, listed here and never in Logs on its own. */
export function GuardrailRequests({ requests, more = 0, link }: { requests: GuardrailRequest[]; more?: number; link: (id: string) => ReactNode }) {
  return <Card title="Guardrail detector calls" titleAs="h2" description="The requests a guardrail rule made to its detector model about this request's input. They are billed to the same key and count toward its spend and limits, never as requests of their own." flush>
    <Table caption="Guardrail detector calls" stack columns={["Request", "Detector model", "Status", { label: "Cost", numeric: true }]}>{requests.map(d => <Tr key={d.root_request_id}>
      <Td>{link(d.root_request_id)}</Td>
      <Td>{d.model}</Td>
      <Td><StatusBadge size="sm" tone={requestStatusTone(d.status)}>{requestStatusLabel(d.status)}</StatusBadge></Td>
      <Td numeric>{d.cost_microusd !== null ? <Money value={d.cost_microusd} /> : d.held_microusd && d.held_microusd !== "0" ? `${formatUsd(d.held_microusd)} on hold` : "Not known yet"}</Td>
    </Tr>)}</Table>
    {more > 0 && <p className={s.note}>{countText(String(more))} more detector call{more === 1 ? "" : "s"} not listed; Cost records list every one.</p>}
  </Card>;
}
/** An async video or batch job: one attempt whose hold stays until the provider reports a terminal state. */
export function JobCard({ job }: { job: JobDetail }) {
  const when = (v: string | null | undefined, missing: string) => v ? <DetailTime value={v} fallback={v} /> : <span className={s.secondary}>{missing}</span>;
  const counts = job.request_counts;
  return <Card title={job.kind === "video" ? "Video job" : "Batch job"} titleAs="h2" description="Created by this request. The hold stays until the provider reports a final state; unknown usage keeps it. Prompts and batch lines are never stored; a finished video is stored, encrypted, in the file store."><DescriptionList dividers items={[
    { label: "Job ID", value: <CopyId value={job.id} label="job ID" head={14} tail={6} /> },
    { label: "State", value: <StatusBadge tone={jobStateTone(job.state)} size="sm">{jobText(job)}</StatusBadge> },
    ...(job.kind === "video" && job.video_seconds != null ? [{ label: "Requested", value: `${job.video_seconds} s · ${job.video_size ?? "default size"}` }] : []),
    ...(job.kind === "batch" ? [{ label: "Requests", value: counts ? `${countText(counts.completed)} completed · ${countText(counts.failed)} failed · ${countText(counts.total)} total` : "Not reported yet" }] : []),
    ...(job.kind === "video" && job.state === "completed" ? [{ label: "Output", value: videoOutputText(job) }] : []),
    ...(job.error_code ? [{ label: "Provider error code", value: job.error_code }] : []),
    { label: "Finished", value: when(job.completed_at, "Not yet") },
    ...(job.cancel_requested_at ? [{ label: "Cancel requested", value: when(job.cancel_requested_at, "") }] : []),
    { label: "Accounting", value: job.settled_at ? <>Recorded <DetailTime value={job.settled_at} fallback={job.settled_at} /></> : <span className={s.secondary}>Waiting for the provider{job.poll_deadline_at ? <> (polled until <DetailTime value={job.poll_deadline_at} fallback={job.poll_deadline_at} />)</> : null}</span> },
    ...(job.deleted_at ? [{ label: "Assets deleted", value: when(job.deleted_at, "") }] : []),
  ]} /></Card>;
}
function RequestDetail({ session, scope, id }: { session: Session; scope: LogsScope; id: string }) {
  const ask = useAction(), nav = useDashboardNavigation(), search: DashboardSearch = nav?.search ?? requestTarget(scope, id, {});
  const filters = scopeFilters(scope, search), view = { cols: search.cols, density: search.density };
  // Neighbours follow the list's filters; filters the server would reject are left out rather than failing the page.
  const built = requestQuery(filters), query = built.error ? requestQuery({ ...filters, q: undefined, start_date: undefined, end_date: undefined, session_id: undefined }).query : built.query;
  const detailPath = scope.kind === "platform" ? `${platformPath}/logs/requests/${encodeURIComponent(id)}` : `${wsPath(scope.workspace.id)}/requests/${encodeURIComponent(id)}`;
  const q = useApi<RequestDetail>(`${detailPath}${query.size ? `?${query}` : ""}`);
  const title = `Request ${id.slice(0, 8)}`;
  useResourceName(title);
  const back = { label: "Logs", search: logsSearch(scope, filters, "requests", view) };
  const r = q.data, served = r?.attempts.at(-1);
  const target = (other: string | null) => other ? { label: shortId(other), render: <ResourceLink search={requestTarget(scope, other, filters, view)} /> } : null;
  const ttft = r?.time_to_first_token_ms ?? served?.time_to_first_token_ms ?? null, generation = r?.generation_ms ?? served?.generation_ms ?? null;
  const speed = r?.tokens_per_second ? tpsText(r.tokens_per_second) : served ? attemptSpeed(served) : undefined;
  const held = r && r.cost_microusd === null && r.held_microusd && r.held_microusd !== "0" ? r.held_microusd : null;
  // Not found and not allowed look the same (the server answers 404 or 403): say so plainly, with no previous/next.
  if (q.error instanceof ApiError && (q.error.status === 404 || q.error.status === 403 || q.error.status === 400)) return <RequestNotFound scope={scope} back={back} />;
  return <Stack gap={6} className={s.page}>
    <PageHeader title={title} meta={r && <StatusBadge tone={requestStatusTone(r.status)}>{requestStatusLabel(r.status)}</StatusBadge>} breadcrumbs={<BackLink {...back} />} description={r ? <><WithIcon icon={<LabIcon model={r.model} size="sm" />}>{r.model}</WithIcon> · {r.key.name}</> : undefined} actions={<PrevNext noun="request" shortcuts prev={target(r?.prev_id ?? null)} next={target(r?.next_id ?? null)} />} />
    {q.isPending ? <p role="status">Loading request…</p> : q.isError ? <ErrorNotice error={q.error} retry={() => void q.refetch()} /> : <>
      <StatTileGrid columns={5} label="Request summary">
        <StatTile label={r!.cost_microusd === null ? "Cost (not final)" : "Cost"} value={r!.cost_microusd === null ? null : <Money value={r!.cost_microusd} />} hint={held ? `${formatUsd(held)} on hold until the cost is known` : r!.cost_microusd === null ? "Not known yet" : "Estimated from configured prices"} />
        <StatTile label="Tokens" value={tokensText(r!.input_tokens, r!.output_tokens, r!.workload_kind) === "Unknown" ? null : tokensText(r!.input_tokens, r!.output_tokens, r!.workload_kind)} hint={tokensText(r!.input_tokens, r!.output_tokens, r!.workload_kind) === "Not applicable" ? "Speech is metered by audio or characters, not tokens" : "Input · output"} />
        <StatTile label="Latency" value={r!.latency_ms === null ? null : latencyText(r!.latency_ms)} hint={r!.streamed ? "Streamed · until the stream ended" : "Until the response completed"} />
        {r!.streamed ? <StatTile label="Time to first token" value={ttft === null ? null : latencyText(ttft)} hint={[generation !== null ? `Generation ${latencyText(generation)}` : null, speed].filter(Boolean).join(" · ") || "Not reported"} />
          : <StatTile label="Generation time" value={generation === null ? null : latencyText(generation)} hint={speed ?? "Upstream time of the attempt that served it"} />}
        <StatTile label="Attempts" value={countText(r!.attempt_count)} hint={r!.attempt_count > 1 ? `${r!.attempt_count - 1} fallback${r!.attempt_count > 2 ? "s" : ""}` : "No fallback"} />
      </StatTileGrid>
      <Card title="Details" titleAs="h2"><DescriptionList dividers items={[
        { label: "Request ID", value: <CopyId value={r!.root_request_id} label="request ID" head={13} tail={12} /> },
        ...(r!.guardrail_parent_request_id ? [{ label: "Detector call for", value: <ResourceLink search={requestTarget(scope, r!.guardrail_parent_request_id, filters, view)}>{shortId(r!.guardrail_parent_request_id)}</ResourceLink> }] : []),
        // Shared (team/project) requests only; a personal request's trace_id is null.
        ...(r!.trace_id ? [{ label: "Trace ID", value: <CopyId value={r!.trace_id} label="trace ID" head={16} tail={16} /> }] : []),
        { label: "Model", value: r!.model },
        // What the provider reported serving (final attempt), else the route's configured id, marked "configured".
        ...(servedModel(r!) ? [{ label: "Upstream model", value: <UpstreamModel row={r!} showRoute /> }] : []),
        ...(scope.kind === "platform" && r!.workspace ? [{ label: "Workspace", value: `${r!.workspace.name} · ${r!.workspace.kind === "project" ? "Project" : "Team"}` }] : []),
        { label: "Key", value: scope.kind === "workspace" ? <ResourceLink search={{ page: "key-detail", ws: scope.workspace.id, record: r!.key.id }}>{r!.key.name}</ResourceLink> : r!.key.name },
        { label: "Finish reason", value: r!.finish_reason ? finishReasonLabel(r!.finish_reason) : r!.status === "in_progress" ? "Not finished yet" : "None reported" },
        { label: "Session", value: r!.session_id ? <ResourceLink search={sessionTarget(scope, r!.session_id, r!.workspace?.id ?? r!.workspace_id, filters)}>{r!.session_id}</ResourceLink> : <span className={s.secondary}>None (the client sent no session ID)</span> },
        ...(r!.app ? [{ label: "App", value: r!.app }] : []),
        ...(r!.cached_input_tokens != null || r!.reasoning_tokens != null ? [{ label: "Token detail", value: [r!.cached_input_tokens != null ? `${countText(r!.cached_input_tokens)} cached input` : null, r!.reasoning_tokens != null ? `${countText(r!.reasoning_tokens)} reasoning` : null].filter(Boolean).join(" · ") }] : []),
        { label: "Started", value: <DetailTime value={r!.started_at} fallback={r!.started_at} /> },
        { label: "Completed", value: r!.completed_at ? <DetailTime value={r!.completed_at} fallback={r!.completed_at} /> : "Not yet" },
        { label: "Type", value: `${workloadText(r!.workload_kind)}${r!.streamed ? " · streamed" : ""}` },
        { label: "Data policy", value: <><DataPolicyBadge policy={dataPolicyOf(served?.data_policy)} /> <span className={s.secondary}>Current setting of the route that served it, not a record of this request.</span></> },
        ...(r!.cost_center ? [{ label: "Cost center", value: `${r!.cost_center.name} · ${r!.cost_center.code}` }] : []),
      ]} /></Card>
      <Card title="Attempts" titleAs="h2" description="In order. A fallback runs only if an earlier attempt failed before any output.">
        <Timeline label="Upstream attempts" items={r!.attempts.map(a => attemptItem(a, r!.attempts, r!.workload_kind))} showDurationBars showTotal empty={r!.status === "blocked" ? `Refused by guardrails before any attempt: nothing of this request was sent to its model or charged${r!.guardrail_requests?.length ? "; the guardrail detector calls below were" : ""}.` : "No attempts are visible for this request."} />
      </Card>
      {!!r!.guardrail_decisions?.length && <GuardrailDecisions decisions={r!.guardrail_decisions} />}
      {/* A detector call's own page is a workspace-wide view's (a member sees it here only). */}
      {!!r!.guardrail_requests?.length && <GuardrailRequests requests={r!.guardrail_requests} more={r!.more_guardrail_requests} link={other => scope.kind === "platform" || scope.workspace.capabilities.view_all_activity ? <ResourceLink search={requestTarget(scope, other, filters, view)}>{shortId(other)}</ResourceLink> : <code title={other}>{shortId(other)}</code>} />}
      {r!.job && <JobCard job={r!.job} />}
      {served?.realtime_responses && <Card title="Realtime responses" titleAs="h2" description="One realtime session is one attempt. Each response reserved a bounded budget window and was valued from its own usage; responses without usage keep their window on hold." actions={canSettleRealtimeSession(session, served) && <Button size="sm" variant="secondary" onClick={e => ask({ ...realtimeSessionAction(r!.workspace_id, served.execution_id), returnFocus: e.currentTarget })}>Settle session</Button>}>
        <Timeline label="Realtime responses" items={served.realtime_responses.map(x => realtimeResponseItem(x, cachedSum, canResolveRealtime(session, served, x) ? (resp, opener) => ask({ ...realtimeResolveAction(r!.workspace_id, served.execution_id, resp), returnFocus: opener }) : undefined))} showDurationBars empty="No responses were created in this session." />
      </Card>}
      <p className={s.note}>Prompts and responses are never stored or shown here.</p>
    </>}
  </Stack>;
}
