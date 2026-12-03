/*
 * Guardrail rule layers (#840, docs/guardrails-design.md §5 "Dashboard"):
 * the rules in effect with their provenance and one sentence on what each
 * inspects and where it goes, and the editor of one layer. A PUT replaces
 * the whole layer, so every edit sends the layer's entries again. Patterns
 * are shown only to the layer's writers and platform staff (the server
 * returns `patterns` to them and a count to everyone else); matched text is
 * never shown anywhere.
 */
import { api, ApiError, platformPath, type Model } from "../lib/api";
import {
  actionHelp, actionLabels, billedNote, unwritable, failOpenNote, inactiveLabels, inspectionSentence, isModelRule, isTightening, kindMatches, kinds, modelCategoryLabels, modelCategoryNouns, modelStatusReasons, neverRead, personalKindLabels, looksFor, looksForLabels, onErrorHelp, outputHelp, outputModeLabels, redactScopeLabels, refusalMessages, refusesWhole, ruleInput, scopeNouns, sourceLabels, stricterActions, systemoneCategories, thresholdError, toInput,
  type EffectiveEntry, type Entry, type InputAction, type OutputMode, type RuleSet, type StoredRule, type Tightening, type Workload,
} from "../lib/guardrails";
import { modelOptionLabel } from "../lib/model-options";
import { parseCheckboxValues, type Field } from "../lib/forms";
import { Alert, Button, Inline, useAction } from "./ui";
import { Badge } from "./ui/badge/badge";
import { Card } from "./ui/card/card";
import { EmptyState } from "./ui/empty-state/empty-state";
import { Table, Td, Tr } from "./ui/table/table";
import { ShieldCheck } from "lucide-react";
import s from "../pages/shared.module.css";

/**
 * Runs a guardrail write, with plain messages for its refusal reasons. A
 * loosening refusal names the platform rule whose tightening is no longer
 * stricter (`names`: rule ids to names).
 */
export async function guardrailWrite<T>(write: () => Promise<T>, names: Record<string, string> = {}): Promise<T> {
  try { return await write(); } catch (error) {
    if (error instanceof ApiError && error.reason === "guardrail_loosen_not_allowed" && error.detail?.rule) {
      const name = names[error.detail.rule];
      throw new ApiError(error.status, error.code, `This workspace's tightening of ${name ? `“${name}”` : "a platform rule"} is no longer stricter than the platform rule. Remove it, then try again.`, error.reason, error.detail);
    }
    // A PUT that would drop a stored rule this release can't write back (#843) names it.
    if (error instanceof ApiError && error.reason === "guardrail_detector_unavailable" && error.detail?.rule) {
      const name = names[error.detail.rule];
      throw new ApiError(error.status, error.code, `This layer holds ${name ? `“${name}”` : "a rule"}, which this release can't write back (a model rule naming personal-data kinds, or one this release can't run): saving the layer would drop it, so the save is refused.`, error.reason, error.detail);
    }
    if (error instanceof ApiError && error.reason && refusalMessages[error.reason]) throw new ApiError(error.status, error.code, refusalMessages[error.reason]!, error.reason, error.detail);
    throw error;
  }
}
/**
 * The layer a write was built from (`expected`): the server refuses the
 * write (409 `guardrail_layer_changed`) when the layer stored now is another
 * one, so a page loaded before another admin's change never undoes it.
 */
export const expectedOf = (set: RuleSet | null | undefined) => set ? { rule_set_id: set.id, revision: set.revision } : null;
/** A write that refetches its page's layer when the server finds it changed, so the next try is built from what is stored. */
export const refetchOnConflict = (refetch: () => unknown) => <T,>(write: Promise<T>): Promise<T> => write.catch((error: unknown) => {
  if (error instanceof ApiError && error.reason === "guardrail_layer_changed") void refetch();
  throw error;
});

const actionTone = (a?: InputAction) => a === "block" ? "danger" as const : a === "redact" ? "warning" as const : a === "monitor" ? "info" as const : "neutral" as const;
export function ActionBadge({ action }: { action?: InputAction }) { return <Badge size="sm" tone={actionTone(action)}>{actionLabels[action ?? "off"]}</Badge>; }

/** The rules in effect, each with its provenance, status and sentence. */
export function EffectiveRules({ entries, caption, tighten }: { entries: EffectiveEntry[]; caption: string; /** Local layer writers: tighten a platform rule. */ tighten?: (e: EffectiveEntry) => void }) {
  const rules = entries;
  if (rules.length === 0) return <EmptyState size="compact" icon={<ShieldCheck />} title="No guardrail rules." description="Requests are not inspected." />;
  return <Table caption={caption} stack columns={["Rule", "Set by", "On input", "Status", ...(tighten ? [""] : [])]}>{rules.map(e => {
    const dangling = e.inactive_reason === "tightened_rule_missing";
    // An active rule whose input action and output mode are both off checks nothing: it is shown as off, not active.
    const checksNothing = e.input?.action === "off" && !checksResponses(e);
    // A model rule whose detector model the workspace can't use now: every check fails under its on_error (#843).
    const unusable = e.active && !checksNothing && e.detector?.model_status && !e.detector.model_status.usable ? e.detector.model_status : undefined;
    const status = !e.active ? <Badge size="sm" tone="warning">{e.inactive_reason ? inactiveLabels[e.inactive_reason] : "Off"}</Badge> : checksNothing ? <Badge size="sm">Off</Badge>
      : e.output_inactive_reason === "pattern_unbounded" ? <><Badge size="sm" tone="warning">Can't stop responses</Badge><span className={s.secondary}>{`A custom pattern can match more than this gateway's stop window holds. ${e.on_error === "fail_open" ? "Responses go on unchecked by it while streaming, recorded as not checked; the whole response is still checked at its end." : "Streamed responses it applies to are cut before anything is sent."} Bound the pattern, or use Block.`}</span></>
      : unusable ? <><Badge size="sm" tone="warning">Model unavailable</Badge><span className={s.secondary}>{`Can't check: ${unusable.reason ? modelStatusReasons[unusable.reason] : "its detector model can't be used"}. ${e.on_error === "fail_closed" ? "Requests it applies to are refused." : "Requests go on unjudged, recorded."}`}</span></>
      : <Badge size="sm" tone="success">Active</Badge>;
    return <Tr key={e.id}>
      <Td><span className={s.primary}>{dangling ? "Tightening of a removed rule" : e.name}</span>{!dangling && <span className={s.secondary}>{inspectionSentence(e)}</span>}</Td>
      <Td><Badge size="sm" variant="outline">{sourceLabels[e.source]}</Badge>{e.tightened_by?.length ? <span className={s.secondary}>Tightened by this workspace</span> : null}</Td>
      <Td>{dangling ? "—" : <ActionBadge action={e.input?.action} />}</Td>
      <Td>{status}</Td>
      {tighten && <Td>{canTighten(e) && <Button size="sm" variant="ghost" aria-label={`Tighten ${e.name}`} onClick={() => tighten(e)}>Tighten</Button>}</Td>}
    </Tr>;
  })}</Table>;
}

/** Whether a rule's output mode runs: Monitor on a rule that covers generation requests. */
const coversGeneration = (e: Partial<StoredRule>) => (e.workloads ?? ["generation", "embeddings"]).includes("generation");
const checksResponses = (e: Partial<StoredRule>) => (e.output?.mode ?? "off") !== "off" && coversGeneration(e);
/** A platform rule in effect that a local entry can still make stricter: a stricter input action, refusing what it can't read, or checking responses. */
const canTighten = (e: EffectiveEntry) => e.source !== "workspace_local" && e.active && (e.input?.action !== "block" || e.uninspectable === "allow"
  // A model rule may be read in full or with a lower threshold (#843), and check responses more strictly (monitor, then block: #844).
  || (isModelRule(e) ? (e.scope ?? "new_content") === "new_content" || (e.threshold ?? 0) > 0 || e.on_error === "fail_open" || (coversGeneration(e) && (e.output?.mode ?? "off") !== "block")
    // A pattern rule that may check responses more strictly, or that stops or holds them and lets one it can't check go on.
    : coversGeneration(e) && ((e.output?.mode ?? "off") !== "block" || (e.on_error === "fail_open" && enforcesOutput(e.output?.mode)))));

/** The output modes, weakest first (a tightening may only move up). */
const outputModes: OutputMode[] = ["off", "monitor", "stop", "block"];
const enforcesOutput = (mode?: string) => mode === "stop" || mode === "block";

/** The server's `on_error` for a rule that names none: block and redact rules, and output stop or hold, fail closed. */
const defaultOnError = (rule: StoredRule) => rule.input.action === "block" || rule.input.action === "redact" || !["off", "monitor"].includes(rule.output?.mode ?? "off") ? "fail_closed" : "fail_open";
/** Custom patterns a layer allows in all (`write.rs` MAX_PATTERNS). */
const LAYER_PATTERNS = 50;
const patternCount = (e: Entry) => isTightening(e) ? 0 : e.detector.pattern_count ?? e.detector.patterns?.length ?? 0;

/** What the rule does with content it can't read (`uninspectable`). */
const unreadableHelp = "Content the gateway can't read: an image, audio or a document that isn't plain text in a request, and every image generation, transcription and realtime request. Let through, it is recorded as not readable: the text beside an image is still checked, but an image prompt, audio and a realtime session are not read at all. Only a Block rule refuses, and it refuses a native batch either way (a batch run in the gateway has each line checked).";
/**
 * The rule dialog. `others`: the layer's patterns outside this rule, which
 * share its limit. `audience`: who the layer's rules apply to, for the
 * warning before a Block rule refuses a whole workload.
 */
const ruleFields = (rule: StoredRule | undefined, others: number, actions: InputAction[] = ["monitor", "redact", "block"], audience = "this workspace", models = false): Field[] => {
  const looks = rule ? looksFor(rule) : "secrets", left = LAYER_PATTERNS - others;
  const detector = rule ? (isModelRule(rule) ? rule.detector.kind : "pattern") : "pattern";
  const model = (v: Record<string, string | undefined>) => v.detector === "systemone" || v.detector === "llm_judge", pattern = (v: Record<string, string | undefined>) => !model(v);
  return [
    { name: "name", label: "Name", required: true, maxLength: 100, value: rule?.name ?? "" },
    // A platform layer may hold a model rule (#843, #844); a new rule chooses its detector, an edited one keeps it.
    { name: "detector", label: "Detector", type: "select", required: true, value: detector, visibleWhen: () => models && !rule,
      help: "Patterns run inside the gateway. A System One rule or a model judge asks a detector model you choose, so the text it reads leaves the gateway.",
      options: [{ value: "pattern", label: "Patterns: checked inside the gateway" }, { value: "systemone", label: "System One model: sends the text it reads to a detector model" }, { value: "llm_judge", label: "Model judge: sends the text it reads to a chat model, which judges it by a rubric" }] },
    ...modelFields(rule, model),
    { name: "protection", label: "Looks for", type: "select", required: true, value: looks, visibleWhen: pattern, options: [
      { value: "secrets", label: "Secrets (keys, tokens, private keys, connection strings)" }, { value: "custom", label: "Custom patterns" },
      { value: "personal", label: "Personal data (choose the kinds)" },
      // Offered only to a rule that already has both (written through the API).
      ...(looks === "both" ? [{ value: "both", label: "Secrets and custom patterns" }] : []),
    ] },
    // No kind is ticked to begin with: a rule looks only for what is chosen, so a Block rule never refuses more than its writer picked.
    { name: "kinds", label: "Kinds", type: "checkboxes", value: JSON.stringify(rule?.detector.kinds ?? []), visibleWhen: v => pattern(v) && v.protection === "personal", requiredWhen: v => pattern(v) && v.protection === "personal", help: "Coding traffic is full of email addresses and IP addresses: start with Monitor and read the decisions before blocking a kind.", validate: (v, all) => pattern(all) && all.protection === "personal" && parseCheckboxValues(v).length === 0 ? "Choose at least one kind: the rule looks only for the kinds chosen." : undefined, options: kinds.map(k => ({ value: k, label: `${personalKindLabels[k]}: ${kindMatches[k]}` })) },
    { name: "patterns", label: "Patterns", type: "textarea", value: rule?.detector.patterns?.join("\n") ?? "", visibleWhen: v => pattern(v) && (v.protection === "custom" || v.protection === "both"), requiredWhen: v => pattern(v) && (v.protection === "custom" || v.protection === "both"), help: `Regular expressions, one per line, 512 bytes each: at most ${LAYER_PATTERNS} in this layer, ${left} for this rule. Use ASCII classes like [0-9].`, validate: (v, all) => !pattern(all) || (all.protection !== "custom" && all.protection !== "both") ? undefined : v.split("\n").filter(p => p.trim()).length > left ? `This layer allows ${LAYER_PATTERNS} patterns in all; ${left} are left for this rule.` : undefined },
    { name: "action", label: "On input", type: "select", required: true, value: rule?.input.action ?? "monitor", visibleWhen: pattern, options: actions.map(a => ({ value: a, label: `${actionLabels[a]}: ${actionHelp[a]}` })) },
    // Responses are checked on generation requests only (#842); a stored mode this release doesn't run is shown as it is.
    { name: "output", label: "On responses", type: "select", value: rule?.output?.mode ?? "off", help: outputHelp, visibleWhen: pattern,
      // Stop and Block withhold output they can't check only when the rule fails closed.
      helpFor: v => enforcesOutput(v.output) && v.on_error === "fail_open" ? "With “If the rule can't run” set to let it go on, a response it can't check (past the size checked, the gateway busy, a pattern too long for the stop window) is sent unchecked and recorded." : undefined,
      validate: (v, all) => {
        if (!pattern(all)) return undefined;
        // A new rule that is off on input checks only responses.
        if (!rule && v === "off" && all.action === "off") return "A rule that is off on input checks only responses: choose a mode here, or an action on input.";
        try { return v !== "off" && !parseCheckboxValues(all.workloads ?? "[]").includes("generation") ? "Responses are checked on generation requests only: tick Generation, or turn this off." : undefined; } catch { return undefined; }
      },
      options: [...outputModes.map(m => ({ value: m, label: outputModeLabels[m] })),
        ...(rule?.output?.mode && !(outputModes as string[]).includes(rule.output.mode) ? [{ value: rule.output.mode, label: `${rule.output.mode} (not run in this release)` }] : [])] },
    // A stored value that is its action's default shows as the default, so changing the action changes it too.
    { name: "on_error", label: "If the rule can't run", type: "select", value: rule?.on_error && rule.on_error !== defaultOnError(rule) ? rule.on_error : "", help: onErrorHelp,
      // A model rule's detector can fail to answer, and capacity can be full: fail-open is then advisory.
      helpFor: v => model(v) ? `${v.on_error === "fail_closed" || (!v.on_error && v.model_action === "block") ? "The request is refused when the detector can't answer or the gateway's guardrail capacity is full." : failOpenNote}` : undefined, options: [{ value: "", label: "Default: refused for Block and Redact on input and Stop and Block on responses, goes on for Monitor" }, { value: "fail_closed", label: "Refuse the request" }, { value: "fail_open", label: "Let the request go on and record it" }] },
    // Redaction rewrites the text of generation requests only (#841).
    { name: "redact_scope", label: "Replace in", type: "select", value: rule?.input.redact_scope ?? "user_text", visibleWhen: v => pattern(v) && v.action === "redact",
      help: "Redact replaces what the rule finds with [REDACTED:…] before the request is sent. Only users' own text is changed (and tool results, when included): assistant turns, tool calls, system text, thinking, tool definitions, stop sequences, the output format and a forced tool's name are sent as written, and what the rule finds there is recorded as monitored. Nothing maps a placeholder back, so replies may contain [REDACTED:…]. For secrets, Block is the action that keeps a value from leaving.",
      options: (["user_text", "latest_user_turn", "all"] as const).map(s => ({ value: s, label: redactScopeLabels[s] })) },
    { name: "uninspectable", label: "What it can't read", type: "select", value: rule?.uninspectable ?? "deny", help: unreadableHelp, options: [{ value: "deny", label: "Refuse the request (Block and Redact rules)" }, { value: "allow", label: "Let it through unread and record it" }] },
    { name: "workloads", label: "Requests", type: "checkboxes", required: true, value: JSON.stringify(rule?.workloads ?? ["generation", "embeddings"]),
      helpFor: v => { try { return refusesWhole({ action: model(v) ? v.model_action : v.action, uninspectable: v.uninspectable, workloads: parseCheckboxValues(v.workloads ?? "[]") as Workload[] }, audience); } catch { return undefined; } },
      validate: (w, all) => { try { return pattern(all) && all.action === "redact" && parseCheckboxValues(w).some(x => x !== "generation") ? "A redact rule covers generation requests only: untick the others." : undefined; } catch { return undefined; } },
      options: [{ value: "generation", label: "Generation (chat, responses, messages)" }, { value: "embeddings", label: "Embeddings" }, { value: "images", label: "Image generation (never read)" }, { value: "audio_transcriptions", label: "Transcription (never read)" }, { value: "realtime", label: "Realtime sessions (never read)" }] },
  ];
};

/** A model served for System One: the dialog's choices (a catalog name). */
const servesSystemone = (m: Model) => m.supported_protocols.includes("systemone");
/** A model a judge rule may name: one that serves Chat Completions (the judge's protocol, checked again at write). */
const servesChat = (m: Model) => m.supported_protocols.includes("chat_completions");
/** A judge rule's own rubric as the server stores it: one line of 1 to 2,000 characters, not only whitespace (`judge::valid_rubric`). */
export const rubricError = (v: string) => !v.trim() ? "Write the rubric: what the judge flags." : [...v].length > 2000 ? "A rubric is at most 2,000 characters." : /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u200b-\u200f\u202a-\u202e\u2060-\u206f\u00ad\ufeff\u061c\u180e]/.test(v) ? "A rubric is one line, with no control or invisible character." : undefined;
/**
 * A model rule's fields (#843, #844, platform layers): the detector model
 * (only models in the catalog that serve the detector's protocol; the server
 * checks again at write), what it asks about (for a judge, also a rubric of
 * its own for custom alone), its action, output mode, threshold, timeout and
 * scope, each with what it reads, costs and where the text goes.
 */
const modelFields = (rule: StoredRule | undefined, model: (v: Record<string, string | undefined>) => boolean): Field[] => {
  const systemone = (v: Record<string, string | undefined>) => v.detector === "systemone", judge = (v: Record<string, string | undefined>) => v.detector === "llm_judge";
  const own = (v: Record<string, string | undefined>) => judge(v) && v.judge_looks === "custom";
  const help = `The text the rule reads is sent to this model, through its route's provider. ${billedNote} A model with no enabled route can be chosen, but the rule can't check until it has one: a workspace's rules in effect then show it as unavailable.`;
  return [
    { name: "model", label: "Detector model", type: "search", value: rule?.detector.kind === "systemone" ? rule.detector.model ?? "" : "", visibleWhen: systemone, requiredWhen: systemone, placeholder: "Search System One models", help,
      search: { path: `${platformPath}/models?type=systemone&enabled=true`, emptyText: "No enabled model serves System One.", initialLabel: rule?.detector.model, option: ((m: Model) => servesSystemone(m) ? { value: m.public_name, label: modelOptionLabel(m) } : undefined) as never } },
    { name: "judge_model", label: "Judge model", type: "search", value: rule?.detector.kind === "llm_judge" ? rule.detector.model ?? "" : "", visibleWhen: judge, requiredWhen: judge, placeholder: "Search chat models",
      help: `${help} Choose a model that answers a forced tool call directly: a model that reasons by default is cut off on every check (refused when the rule refuses, unjudged when it lets the request go on).`,
      search: { path: `${platformPath}/models?type=generation&enabled=true`, emptyText: "No enabled model serves Chat Completions.", initialLabel: rule?.detector.model, option: ((m: Model) => servesChat(m) ? { value: m.public_name, label: modelOptionLabel(m) } : undefined) as never } },
    { name: "judge_looks", label: "Judges by", type: "select", required: true, value: rule?.detector.rubric !== undefined || rule?.detector.has_rubric ? "custom" : "builtin", visibleWhen: judge,
      options: [{ value: "builtin", label: "Built-in rubrics: moderation, prompt injection or personal data" }, { value: "custom", label: "A rubric of its own: what you write it to flag" }] },
    { name: "rubric", label: "Rubric", value: rule?.detector.rubric ?? "", maxLength: 2000, visibleWhen: own, requiredWhen: own, validate: (v, all) => own(all) ? rubricError(v) : undefined,
      help: "One line the judge reads beside its fixed instructions: “Flag the text if it names Project Falcon.” It can't change the instructions or what the judge answers. Platform Admins write it; auditors and this layer's writers read it, and the audit log counts it, never its text." },
    { name: "categories", label: "Asks about", type: "checkboxes", value: JSON.stringify(rule?.detector.rubric !== undefined ? [] : rule?.detector.categories ?? []), visibleWhen: v => model(v) && !own(v), requiredWhen: v => model(v) && !own(v),
      validate: (v, all) => model(all) && !own(all) && parseCheckboxValues(v).length === 0 ? "Choose at least one: the model is asked about each." : undefined,
      options: systemoneCategories.map(c => ({ value: c, label: `${modelCategoryLabels[c]}: ${modelCategoryNouns[c]}` })) },
    { name: "model_action", label: "On input", type: "select", required: true, value: rule && rule.input.action !== "redact" ? rule.input.action : "monitor", visibleWhen: model,
      options: [{ value: "off", label: `${actionLabels.off}: ${actionHelp.off}` }, { value: "monitor", label: `${actionLabels.monitor}: ${actionHelp.monitor}` }, { value: "block", label: `${actionLabels.block}: the request is refused before it reaches its provider (the text the rule reads has gone to the detector model)` }] },
    // A model judges the whole response once, after it is generated: it monitors or blocks it, never stops it mid-stream.
    { name: "model_output", label: "On responses", type: "select", required: true, value: rule?.output?.mode ?? "off", visibleWhen: model,
      help: "Monitor sends the response's text to the model after the client has it, and records what it finds. Block holds the response until the model answers, then sends or withholds it; the response is charged either way, and the model's call is billed too.",
      validate: (v, all) => {
        if (!model(all)) return undefined;
        if (!rule && v === "off" && all.model_action === "off") return "A rule that is off on input checks only responses: choose a mode here, or an action on input.";
        try { return v !== "off" && !parseCheckboxValues(all.workloads ?? "[]").includes("generation") ? "Responses are checked on generation requests only: tick Generation, or turn this off." : undefined; } catch { return undefined; }
      },
      options: [{ value: "off", label: "Off: responses are not checked" }, { value: "monitor", label: "Monitor: recorded after the response" }, { value: "block", label: "Block: held until the model answers" }] },
    { name: "threshold", label: "Threshold", inputMode: "decimal", value: String(rule?.threshold ?? 0.5), visibleWhen: model, requiredWhen: model, validate: (v, all) => model(all) ? thresholdError(v) : undefined,
      help: "A category is found when the model's score reaches this, from 0 to 1 in thousandths. Lower finds more; a workspace can lower it, never raise it." },
    { name: "timeout_ms", label: "Timeout (ms)", type: "number", min: 1, max: 30000, value: String(rule?.timeout_ms ?? 5000), visibleWhen: model, requiredWhen: model,
      help: "How long one check may take: at most 30 s, and never past the request's own deadline. A check that runs out of time fails under “If the rule can't run”." },
    { name: "scope", label: "Reads", type: "select", required: true, value: rule?.scope ?? "new_content", visibleWhen: model,
      help: `${neverRead} Text past 64 KiB is more than the model reads: a rule that refuses then refuses the request, and one that lets it go on checks nothing, except that All turns then asks about the new content (when that fits).`,
      options: [
        { value: "new_content", label: `New content: ${scopeNouns.new_content} (the default: one short check per request; a client can place its own text before an assistant turn of its own, where this doesn't read it)` },
        { value: "all", label: `All turns: ${scopeNouns.all} (each check reads every user and tool text so far, so its cost grows with the conversation)` },
      ] },
  ];
};

const list = (items: string[]) => items.length <= 1 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;

/** How far a platform layer's change reaches, stated in its dialogs. */
export type Reach = { change: string; remove: string };

/**
 * One layer's own entries. `save` receives the layer's full entry list.
 * Platform layers also carry `local_only` (kept text inside the gateway).
 */
export function LayerEditor({ title, description, set, writable: may, save, localOnly, onLocalOnly, empty, marks, reach, names, audience, models }: {
  title: string; description?: string; set: RuleSet | null; writable: boolean; save: (rules: Record<string, unknown>[], signal: AbortSignal) => Promise<unknown>;
  /** Platform layers: whether rules must keep text inside the gateway. */ localOnly?: boolean; onLocalOnly?: (value: boolean, signal: AbortSignal) => Promise<unknown>; empty?: string;
  /** Local layers: tightenings that no longer apply in full, with what the next save does to them. */ marks?: ReadonlyMap<string, string>;
  /** Platform layers: who an edit or removal affects. */ reach?: Reach;
  /** Platform rule ids to names, for a loosening refusal. */ names?: Record<string, string>;
  /** Who the layer's rules apply to ("every Team workspace"), for the dialog's warning. */ audience?: string;
  /** Platform layers: a new rule may be a System One or model judge rule (#843, #844). */ models?: boolean;
}) {
  const ask = useAction(), entries = set?.rules ?? [], all = () => entries.map(toInput);
  // A layer holding a rule this dashboard can't write back is read-only here: any save would drop or change that rule.
  const held = entries.filter(unwritable), writable = may && held.length === 0;
  const others = (id?: string) => entries.filter(e => e.id !== id).reduce((n, e) => n + patternCount(e), 0);
  // The layer's own rule names too: a refusal of a save that would drop one names it.
  const own = Object.fromEntries(entries.filter((e): e is StoredRule => !isTightening(e)).map(r => [r.id, r.name]));
  const write = <T,>(run: () => Promise<T>) => guardrailWrite(run, { ...own, ...names });
  const add = () => ask({ title: `Add a rule to ${title.toLowerCase()}`, description: reach?.change, fields: ruleFields(undefined, others(), ["off", "monitor", "redact", "block"], audience, models && !localOnly), submitLabel: "Add rule", successNotice: "Rule added.", run: (v, signal) => write(() => save([...all(), ruleInput(v)], signal)) });
  const edit = (rule: StoredRule) => ask({ title: `Edit ${rule.name}`, description: reach?.change, fields: ruleFields(rule, others(rule.id), rule.input.action === "off" ? ["off", "monitor", "redact", "block"] : ["monitor", "redact", "block"], audience, models), submitLabel: "Save rule", successNotice: "Rule saved.", run: (v, signal) => write(() => save(entries.map(e => e.id === rule.id ? ruleInput(v, toInput(rule)) : toInput(e)), signal)) });
  const remove = (e: Entry) => ask({ title: isTightening(e) ? (names?.[e.tightens] ? `Remove tightening of “${names[e.tightens]}”?` : "Remove this tightening?") : `Remove ${(e as StoredRule).name}?`, description: isTightening(e) ? "The platform rule runs as the platform set it." : `Requests are no longer checked by this rule.${reach ? ` ${reach.remove}` : ""}`, danger: true, submitLabel: "Remove", successNotice: "Rule removed.", run: (_, signal) => write(() => save(entries.filter(x => x.id !== e.id).map(toInput), signal)) });
  // A layer that holds a model rule can't keep text inside: the server refuses that (403) until the rule is removed.
  const hasSystemOne = entries.some(e => !isTightening(e) && e.detector.kind === "systemone");
  const hasJudge = entries.some(e => !isTightening(e) && e.detector.kind === "llm_judge");
  const sendsOutNote = !localOnly && (hasSystemOne || hasJudge)
    ? hasSystemOne && hasJudge
      ? " This layer holds System One and model judge rules, which send the text they read to their detector models: remove them before turning this on."
      : ` This layer holds a ${hasJudge ? "model judge" : "System One"} rule, which sends the text it reads to its detector model: remove it before turning this on.`
    : "";
  const local = () => ask({ title: "Keep text inside the gateway?", description: `When on, no rule of this layer or of a workspace's own rules may send text out of the gateway to be checked. Pattern rules check text inside the gateway.${sendsOutNote}${reach ? ` ${reach.change}` : ""}`, fields: [{ name: "local_only", label: "Keep text inside the gateway", type: "switch", value: String(!!localOnly) }], submitLabel: "Save", run: (v, signal) => write(() => onLocalOnly!(v.local_only === "true", signal)) });
  return <Card title={title} titleAs="h2" description={description} flush={entries.length > 0 && !(may && held.length)}
    actions={writable && <Inline gap={2}>{onLocalOnly && <Button size="sm" variant="ghost" onClick={local}>Text stays inside: {localOnly ? "On" : "Off"}</Button>}<Button size="sm" variant="secondary" onClick={add}>Add rule</Button></Inline>}>
    {may && held.length > 0 && <Alert tone="warning" title="Read-only here">{`This layer holds ${list(held.map(r => `“${(r as StoredRule).name}”`))}, which this release can't write back (a model rule naming personal-data kinds): saving the layer would drop or change it, so it can't be edited here.`}</Alert>}
    {entries.length === 0 ? <EmptyState size="compact" icon={<ShieldCheck />} title={empty ?? "No rules."} description={writable ? "Add a rule to check requests." : undefined} /> :
      <Table caption={title} stack columns={["Rule", "On input", ...(writable ? [""] : [])]}>{entries.map(e => {
        if (isTightening(e)) {
          const target = names?.[e.tightens];
          const heading = marks?.has(e.id)
            ? (target ? `Tightening of “${target}” that no longer applies in full` : "Tightening that no longer applies in full")
            : (target ? `Tightens “${target}”` : "Tightens a platform rule");
          return <Tr key={e.id}><Td><span className={s.primary}>{heading}</span><span className={s.secondary}>{marks?.get(e.id) ?? tighteningSentence(e)}</span></Td><Td><ActionBadge action={e.input?.action} /></Td>{writable && <Td><Button size="sm" variant="ghost" aria-label={target ? `Remove tightening of ${target}` : "Remove tightening"} onClick={() => remove(e)}>Remove</Button></Td>}</Tr>;
        }
        const detectorKind = e.detector.kind === "llm_judge" ? "Model judge" : isModelRule(e) ? "System One" : looksForLabels[looksFor(e)];
        return <Tr key={e.id}><Td><span className={s.primary}>{e.name}</span><span className={s.secondary}>{detectorKind} · {inspectionSentence(e)}</span></Td><Td><ActionBadge action={e.input.action} /></Td>{writable && <Td><Inline gap={1}><Button size="sm" variant="ghost" aria-label={`Edit ${e.name}`} onClick={() => edit(e)}>Edit</Button><Button size="sm" variant="ghost" aria-label={`Remove ${e.name}`} onClick={() => remove(e)}>Remove</Button></Inline></Td>}</Tr>;
      })}
      </Table>}
  </Card>;
}

/**
 * "Tighten…": one platform rule made stricter by a tightening entry of the
 * local layer, with a stricter input action. `rule` is the rule as it runs
 * (already tightened), so the choices start from what is in effect; any
 * other setting of an existing tightening is kept (the save leaves out what
 * is no longer stricter than the live platform rule).
 */
export function tightenRule(ask: ReturnType<typeof useAction>, rule: EffectiveEntry, local: RuleSet | null, save: (rules: Record<string, unknown>[], signal: AbortSignal) => Promise<unknown>, names: Record<string, string> = {}) {
  // Redact is offered only for a pattern rule that covers generation alone (the one workload it can rewrite):
  // a model rule's detector monitors or blocks (#843).
  const model = isModelRule(rule), redactable = !model && (rule.workloads ?? ["generation", "embeddings"]).every(w => w === "generation");
  const current = rule.input?.action ?? "off", options = stricterActions(current, redactable ? ["off", "monitor", "redact", "block"] : undefined).filter(a => a !== current);
  const others = (local?.rules ?? []).filter(e => !(isTightening(e) && e.tightens === rule.id));
  const existing = (local?.rules ?? []).find((e): e is Tightening => isTightening(e) && e.tightens === rule.id);
  // Refusing what it can't read is stricter than letting it through: offered when the rule lets it through.
  const unread = rule.uninspectable === "allow";
  // A stricter output mode: offered when the rule covers generation and doesn't hold responses whole yet.
  // A model rule judges a whole response once: monitor or block, never stop (#844).
  const mode = (rule.output?.mode ?? "off") as OutputMode, modes = outputModes.slice(outputModes.indexOf(mode) + 1).filter(m => !model || m !== "stop");
  const outputs = coversGeneration(rule) && modes.length > 0;
  // A tightening keeps the platform rule's failure mode: a fail-open rule
  // that stops or holds responses (already, or made to here) sends one it
  // can't check unchecked, unless the tightening makes it refuse, offered
  // in the same step; when nothing else is left to tighten, that is the
  // choice to make.
  const closesOutput = !model && coversGeneration(rule) && rule.on_error === "fail_open" && (enforcesOutput(mode) || modes.some(enforcesOutput));
  const enforced = (all: Record<string, string | undefined>) => enforcesOutput(all.output || mode);
  // A model rule may be read in full, or find more with a lower threshold.
  const widen = model && (rule.scope ?? "new_content") === "new_content", base = typeof rule.threshold === "number" ? rule.threshold : undefined;
  // A fail-open model rule is advisory under load: a workspace may make it refuse instead.
  const lower = model && base !== undefined && base > 0, closes = model && rule.on_error === "fail_open", more = outputs || widen || lower || closes || closesOutput;
  // A model rule's tightening must change something: an action, refusing what it can't read, the scope, the threshold or the failure mode.
  const unchanged = (all: Record<string, string | undefined>) => model && !all.action && !all.output && !all.scope && !all.threshold?.trim() && !all.on_error && !((current === "block" || all.action === "block") && all.uninspectable);
  // The first model setting offered says a choice is needed while none is made.
  const first = [options.length ? "action" : "", outputs && model ? "output" : "", widen ? "scope" : "", lower ? "threshold" : "", closes ? "on_error" : ""].find(Boolean);
  const needed = (name: string) => (all: Record<string, string | undefined>) => first === name && unchanged(all);
  // A rule that names a workload this release never reads refuses all of it once it blocks and refuses what it can't read.
  const warning = (v: Record<string, string | undefined>) => refusesWhole({ action: v.action || current, uninspectable: v.uninspectable || rule.uninspectable, workloads: rule.workloads }, "this workspace");
  ask({ title: `Tighten ${rule.name}`, description: `This workspace can make a platform rule stricter, never weaker.${model ? " Choose at least one: a stricter action, a stricter check of responses, reading all turns, a lower threshold or refusing when the detector can't answer. A model rule is never redacted, and never stops a response mid-stream." : ""}`, fields: [
    // A rule that does not block has nothing else to tighten: its action is always chosen (only Block refuses what it can't read).
    // With responses to check as well, the input action may be kept.
    ...(options.length ? [{ name: "action", label: "On input", type: "select" as const, required: !more, value: more && model ? "" : options[options.length - 1] ?? "block", helpFor: warning,
      requiredWhen: needed("action"),
      options: [...(more ? [{ value: "", label: `Keep: ${actionLabels[current]}` }] : []), ...options.map(a => ({ value: a, label: `${actionLabels[a]}: ${actionHelp[a]}` }))] }] : []),
    // Only a Block rule refuses: offered when the rule blocks, or is made to. A rule that already blocks has only this to tighten.
    // With responses to check as well, a rule that already blocks may keep letting unreadable content through.
    ...(unread ? [{ name: "uninspectable", label: "What it can't read", type: "select" as const, value: "deny", help: unreadableHelp, helpFor: warning, required: current === "block" && !more,
      visibleWhen: (all: Record<string, string | undefined>) => current === "block" || all.action === "block",
      options: [...(current === "block" && !more ? [] : [{ value: "", label: "Keep: let it through unread" }]), { value: "deny", label: "Refuse the request" }] }] : []),
    ...(widen ? [{ name: "scope", label: "Reads", type: "select" as const, value: "",
      requiredWhen: needed("scope"), help: `${neverRead} All turns costs more: each check reads the whole conversation.`,
      options: [{ value: "", label: `Keep: ${scopeNouns.new_content}` }, { value: "all", label: `All turns: ${scopeNouns.all}` }] }] : []),
    ...(lower ? [{ name: "threshold", label: "Threshold", inputMode: "decimal" as const, value: "", hint: `Now ${base}`,
      help: `Lower finds more: from 0 up to the platform's ${base}, in thousandths. Leave it empty to keep ${base}.`,
      requiredWhen: needed("threshold"),
      validate: (v: string) => thresholdError(v) ?? (Number(v) >= base! ? `Enter a threshold lower than the platform's ${base}: a workspace can only lower it.` : undefined) }] : []),
    ...(closes ? [{ name: "on_error", label: "If the detector can't answer", type: "select" as const, value: "", requiredWhen: needed("on_error"), help: failOpenNote,
      options: [{ value: "", label: "Keep: the request goes on unjudged, recorded" }, { value: "fail_closed", label: "Refuse the request (also when the gateway's guardrail capacity is full)" }] }] : []),
    ...(outputs ? [{ name: "output", label: "On responses", type: "select" as const, value: model || options.length || unread || closesOutput ? "" : modes[0], help: outputHelp, required: !model && !options.length && !unread && !closesOutput,
      // A tightening that keeps everything would change nothing: then responses (or the failure mode) must be chosen.
      // A hidden "What it can't read" (shown only for a rule that blocks or is made to) counts for nothing.
      // A model rule's: required as its first setting while nothing is chosen.
      requiredWhen: model ? needed("output") : (all: Record<string, string | undefined>) => !all.action && !all.on_error && !((current === "block" || all.action === "block") && all.uninspectable),
      options: [...(model || options.length || unread || closesOutput ? [{ value: "", label: mode === "off" ? "Keep: responses are not checked" : `Keep: ${outputModeLabels[mode].split(":")[0]}` }] : []), ...modes.map(m => ({ value: m, label: outputModeLabels[m] }))] }] : []),
    ...(closesOutput ? [{ name: "on_error", label: "If the rule can't check a response", type: "select" as const, value: "",
      visibleWhen: enforced,
      // The one change left: required while nothing else is chosen.
      requiredWhen: (all: Record<string, string | undefined>) => enforced(all) && !all.action && !all.output && !((current === "block" || all.action === "block") && all.uninspectable),
      help: "The platform rule lets a response it can't check go on (its failure mode stays unless this tightening changes it): past the size checked, the gateway busy, or a pattern too long for the stop window, the response is sent unchecked and recorded.",
      options: [{ value: "", label: "Keep: the response goes on unchecked, recorded" }, { value: "fail_closed", label: "Refuse: withhold or cut a response the rule can't check (it is still charged)" }] }] : []),
  ],
    submitLabel: "Tighten", successNotice: "Rule tightened.",
    run: (v, signal) => {
      const { input: _input, uninspectable: _unread, output: _output, scope: _scope, threshold: _threshold, ...kept } = existing ? toInput(existing) : {};
      const scope = v.scope === "all" || existing?.scope === "all" ? { scope: "all" } : {};
      const threshold = v.threshold?.trim() ? { threshold: Number(v.threshold) } : typeof existing?.threshold === "number" ? { threshold: existing.threshold } : {};
      const output = v.output ? { output: { mode: v.output } } : existing?.output ? { output: existing.output } : {};
      const action = v.action ? { input: { action: v.action } } : existing?.input?.action ? { input: { action: existing.input.action } } : {};
      const blocks = current === "block" || v.action === "block";
      const deny = (blocks && v.uninspectable === "deny") || existing?.uninspectable === "deny" ? { uninspectable: "deny" } : {};
      // A failure mode chosen for stopped or held responses is sent only while one is chosen.
      const onError = v.on_error && (model || enforcesOutput(v.output || mode)) ? { on_error: v.on_error } : {};
      return guardrailWrite(() => save([...others.map(toInput), { ...kept, tightens: rule.id, ...action, ...deny, ...output, ...scope, ...threshold, ...onError }], signal), names);
    } });
}
/** What a tightening entry changes, in a few words. */
const tighteningSentence = (e: Tightening) => [
  ...(e.input?.action ? [`On input: ${actionLabels[e.input.action]}`] : []),
  ...(e.uninspectable === "deny" ? ["Refuses what it can't read"] : []),
  ...(e.output?.mode && e.output.mode !== "off" ? [`On responses: ${outputModeLabels[e.output.mode as OutputMode]?.split(":")[0] ?? e.output.mode}`] : []),
  ...(e.on_error === "fail_closed" ? ["Refuses the request, or withholds the response, if the rule can't check it"] : []),
  ...(e.scope === "all" ? ["Reads all turns"] : []),
  ...(typeof e.threshold === "number" ? [`Threshold: ${e.threshold}`] : []),
].join(" · ") || "Refuses the request, or withholds the response, if the rule can't check it";

/** PUT a platform layer (type default or override) built from `from`: `local_only` is stated every time. */
export const putPlatformLayer = (path: string, from: RuleSet | null | undefined, localOnly: boolean, rules: Record<string, unknown>[], signal: AbortSignal) => api(path, { method: "PUT", body: { local_only: localOnly, expected: expectedOf(from), rules }, signal });
