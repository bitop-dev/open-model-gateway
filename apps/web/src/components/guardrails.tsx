/*
 * Guardrail rule layers (#840, docs/guardrails-design.md §5 "Dashboard"):
 * the rules in effect with their provenance and one sentence on what each
 * inspects and where it goes, and the editor of one layer. A PUT replaces
 * the whole layer, so every edit sends the layer's entries again. Patterns
 * are shown only to the layer's writers and platform staff (the server
 * returns `patterns` to them and a count to everyone else); matched text is
 * never shown anywhere.
 */
import { api, ApiError } from "../lib/api";
import {
  actionHelp, actionLabels, inactiveLabels, inspectionSentence, isTightening, kindMatches, kinds, personalKindLabels, looksFor, looksForLabels, onErrorHelp, outputHelp, redactScopeLabels, refusalMessages, refusesWhole, ruleInput, sourceLabels, stricterActions, toInput,
  type EffectiveEntry, type Entry, type InputAction, type RuleSet, type StoredRule, type Tightening, type Workload,
} from "../lib/guardrails";
import { parseCheckboxValues, type Field } from "../lib/forms";
import { Button, Inline, useAction } from "./ui";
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
    const status = !e.active ? <Badge size="sm" tone="warning">{e.inactive_reason ? inactiveLabels[e.inactive_reason] : "Off"}</Badge> : checksNothing ? <Badge size="sm">Off</Badge> : <Badge size="sm" tone="success">Active</Badge>;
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
const canTighten = (e: EffectiveEntry) => e.source !== "workspace_local" && e.active && (e.input?.action !== "block" || e.uninspectable === "allow" || (coversGeneration(e) && (e.output?.mode ?? "off") === "off"));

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
const ruleFields = (rule: StoredRule | undefined, others: number, actions: InputAction[] = ["monitor", "redact", "block"], audience = "this workspace"): Field[] => {
  const looks = rule ? looksFor(rule) : "secrets", left = LAYER_PATTERNS - others;
  return [
    { name: "name", label: "Name", required: true, maxLength: 100, value: rule?.name ?? "" },
    { name: "protection", label: "Looks for", type: "select", required: true, value: looks, options: [
      { value: "secrets", label: "Secrets (keys, tokens, private keys, connection strings)" }, { value: "custom", label: "Custom patterns" },
      { value: "personal", label: "Personal data (choose the kinds)" },
      // Offered only to a rule that already has both (written through the API).
      ...(looks === "both" ? [{ value: "both", label: "Secrets and custom patterns" }] : []),
    ] },
    // No kind is ticked to begin with: a rule looks only for what is chosen, so a Block rule never refuses more than its writer picked.
    { name: "kinds", label: "Kinds", type: "checkboxes", value: JSON.stringify(rule?.detector.kinds ?? []), visibleWhen: v => v.protection === "personal", requiredWhen: v => v.protection === "personal", help: "Coding traffic is full of email addresses and IP addresses: start with Monitor and read the decisions before blocking a kind.", validate: (v, all) => all.protection === "personal" && parseCheckboxValues(v).length === 0 ? "Choose at least one kind: the rule looks only for the kinds chosen." : undefined, options: kinds.map(k => ({ value: k, label: `${personalKindLabels[k]}: ${kindMatches[k]}` })) },
    { name: "patterns", label: "Patterns", type: "textarea", value: rule?.detector.patterns?.join("\n") ?? "", visibleWhen: v => v.protection === "custom" || v.protection === "both", requiredWhen: v => v.protection === "custom" || v.protection === "both", help: `Regular expressions, one per line, 512 bytes each: at most ${LAYER_PATTERNS} in this layer, ${left} for this rule. Use ASCII classes like [0-9].`, validate: (v, all) => all.protection !== "custom" && all.protection !== "both" ? undefined : v.split("\n").filter(p => p.trim()).length > left ? `This layer allows ${LAYER_PATTERNS} patterns in all; ${left} are left for this rule.` : undefined },
    { name: "action", label: "On input", type: "select", required: true, value: rule?.input.action ?? "monitor", options: actions.map(a => ({ value: a, label: `${actionLabels[a]}: ${actionHelp[a]}` })) },
    // Responses are checked on generation requests only (#842); a stored mode this release doesn't run is shown as it is.
    { name: "output", label: "On responses", type: "select", value: rule?.output?.mode ?? "off", help: outputHelp,
      validate: (v, all) => {
        // A new rule that is off on input checks only responses.
        if (!rule && v === "off" && all.action === "off") return "A rule that is off on input checks only responses: choose Monitor here, or an action on input.";
        try { return v !== "off" && !parseCheckboxValues(all.workloads ?? "[]").includes("generation") ? "Responses are checked on generation requests only: tick Generation, or turn this off." : undefined; } catch { return undefined; }
      },
      options: [{ value: "off", label: "Off: responses are not checked" }, { value: "monitor", label: "Monitor: record what responses contain, never change them" },
        ...(rule?.output?.mode && !["off", "monitor"].includes(rule.output.mode) ? [{ value: rule.output.mode, label: `${rule.output.mode} (not run in this release)` }] : [])] },
    // A stored value that is its action's default shows as the default, so changing the action changes it too.
    { name: "on_error", label: "If the rule can't run", type: "select", value: rule?.on_error && rule.on_error !== defaultOnError(rule) ? rule.on_error : "", help: onErrorHelp, options: [{ value: "", label: "Default: refused for Block and Redact, goes on for Monitor" }, { value: "fail_closed", label: "Refuse the request" }, { value: "fail_open", label: "Let the request go on and record it" }] },
    // Redaction rewrites the text of generation requests only (#841).
    { name: "redact_scope", label: "Replace in", type: "select", value: rule?.input.redact_scope ?? "user_text", visibleWhen: v => v.action === "redact",
      help: "Redact replaces what the rule finds with [REDACTED:…] before the request is sent. Only users' own text is changed (and tool results, when included): assistant turns, tool calls, system text, thinking, tool definitions, stop sequences, the output format and a forced tool's name are sent as written, and what the rule finds there is recorded as monitored. Nothing maps a placeholder back, so replies may contain [REDACTED:…]. For secrets, Block is the action that keeps a value from leaving.",
      options: (["user_text", "latest_user_turn", "all"] as const).map(s => ({ value: s, label: redactScopeLabels[s] })) },
    { name: "uninspectable", label: "What it can't read", type: "select", value: rule?.uninspectable ?? "deny", help: unreadableHelp, options: [{ value: "deny", label: "Refuse the request (Block and Redact rules)" }, { value: "allow", label: "Let it through unread and record it" }] },
    { name: "workloads", label: "Requests", type: "checkboxes", required: true, value: JSON.stringify(rule?.workloads ?? ["generation", "embeddings"]),
      helpFor: v => { try { return refusesWhole({ action: v.action, uninspectable: v.uninspectable, workloads: parseCheckboxValues(v.workloads ?? "[]") as Workload[] }, audience); } catch { return undefined; } },
      validate: (w, all) => { try { return all.action === "redact" && parseCheckboxValues(w).some(x => x !== "generation") ? "A redact rule covers generation requests only: untick the others." : undefined; } catch { return undefined; } },
      options: [{ value: "generation", label: "Generation (chat, responses, messages)" }, { value: "embeddings", label: "Embeddings" }, { value: "images", label: "Image generation (never read)" }, { value: "audio_transcriptions", label: "Transcription (never read)" }, { value: "realtime", label: "Realtime sessions (never read)" }] },
  ];
};

/** How far a platform layer's change reaches, stated in its dialogs. */
export type Reach = { change: string; remove: string };

/**
 * One layer's own entries. `save` receives the layer's full entry list.
 * Platform layers also carry `local_only` (kept text inside the gateway).
 */
export function LayerEditor({ title, description, set, writable, save, localOnly, onLocalOnly, empty, marks, reach, names, audience }: {
  title: string; description?: string; set: RuleSet | null; writable: boolean; save: (rules: Record<string, unknown>[], signal: AbortSignal) => Promise<unknown>;
  /** Platform layers: whether rules must keep text inside the gateway. */ localOnly?: boolean; onLocalOnly?: (value: boolean, signal: AbortSignal) => Promise<unknown>; empty?: string;
  /** Local layers: tightenings that no longer apply in full, with what the next save does to them. */ marks?: ReadonlyMap<string, string>;
  /** Platform layers: who an edit or removal affects. */ reach?: Reach;
  /** Platform rule ids to names, for a loosening refusal. */ names?: Record<string, string>;
  /** Who the layer's rules apply to ("every Team workspace"), for the dialog's warning. */ audience?: string;
}) {
  const ask = useAction(), entries = set?.rules ?? [], all = () => entries.map(toInput);
  const others = (id?: string) => entries.filter(e => e.id !== id).reduce((n, e) => n + patternCount(e), 0);
  const write = <T,>(run: () => Promise<T>) => guardrailWrite(run, names);
  const add = () => ask({ title: `Add a rule to ${title.toLowerCase()}`, description: reach?.change, fields: ruleFields(undefined, others(), ["off", "monitor", "redact", "block"], audience), submitLabel: "Add rule", successNotice: "Rule added.", run: (v, signal) => write(() => save([...all(), ruleInput(v)], signal)) });
  const edit = (rule: StoredRule) => ask({ title: `Edit ${rule.name}`, description: reach?.change, fields: ruleFields(rule, others(rule.id), rule.input.action === "off" ? ["off", "monitor", "redact", "block"] : ["monitor", "redact", "block"], audience), submitLabel: "Save rule", successNotice: "Rule saved.", run: (v, signal) => write(() => save(entries.map(e => e.id === rule.id ? ruleInput(v, toInput(rule)) : toInput(e)), signal)) });
  const remove = (e: Entry) => ask({ title: isTightening(e) ? "Remove this tightening?" : `Remove ${(e as StoredRule).name}?`, description: isTightening(e) ? "The platform rule runs as the platform set it." : `Requests are no longer checked by this rule.${reach ? ` ${reach.remove}` : ""}`, danger: true, submitLabel: "Remove", successNotice: "Rule removed.", run: (_, signal) => write(() => save(entries.filter(x => x.id !== e.id).map(toInput), signal)) });
  const local = () => ask({ title: "Keep text inside the gateway?", description: `When on, no rule of this layer or of a workspace's own rules may send text out of the gateway to be checked. Every rule in this release checks text inside the gateway.${reach ? ` ${reach.change}` : ""}`, fields: [{ name: "local_only", label: "Keep text inside the gateway", type: "switch", value: String(!!localOnly) }], submitLabel: "Save", run: (v, signal) => write(() => onLocalOnly!(v.local_only === "true", signal)) });
  return <Card title={title} titleAs="h2" description={description} flush={entries.length > 0}
    actions={writable && <Inline gap={2}>{onLocalOnly && <Button size="sm" variant="ghost" onClick={local}>Text stays inside: {localOnly ? "On" : "Off"}</Button>}<Button size="sm" variant="secondary" onClick={add}>Add rule</Button></Inline>}>
    {entries.length === 0 ? <EmptyState size="compact" icon={<ShieldCheck />} title={empty ?? "No rules."} description={writable ? "Add a rule to check requests." : undefined} /> :
      <Table caption={title} stack columns={["Rule", "On input", ...(writable ? [""] : [])]}>{entries.map(e => isTightening(e)
        ? <Tr key={e.id}><Td><span className={s.primary}>{marks?.has(e.id) ? "Tightening that no longer applies in full" : "Tightens a platform rule"}</span><span className={s.secondary}>{marks?.get(e.id) ?? tighteningSentence(e)}</span></Td><Td><ActionBadge action={e.input?.action} /></Td>{writable && <Td><Button size="sm" variant="ghost" aria-label="Remove tightening" onClick={() => remove(e)}>Remove</Button></Td>}</Tr>
        : <Tr key={e.id}><Td><span className={s.primary}>{e.name}</span><span className={s.secondary}>{looksForLabels[looksFor(e)]} · {inspectionSentence(e)}</span></Td><Td><ActionBadge action={e.input.action} /></Td>{writable && <Td><Inline gap={1}><Button size="sm" variant="ghost" aria-label={`Edit ${e.name}`} onClick={() => edit(e)}>Edit</Button><Button size="sm" variant="ghost" aria-label={`Remove ${e.name}`} onClick={() => remove(e)}>Remove</Button></Inline></Td>}</Tr>)}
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
  // Redact is offered only for a rule that covers generation alone (the one workload it can rewrite).
  const redactable = (rule.workloads ?? ["generation", "embeddings"]).every(w => w === "generation");
  const current = rule.input?.action ?? "off", options = stricterActions(current, redactable ? ["off", "monitor", "redact", "block"] : undefined).filter(a => a !== current);
  const others = (local?.rules ?? []).filter(e => !(isTightening(e) && e.tightens === rule.id));
  const existing = (local?.rules ?? []).find((e): e is Tightening => isTightening(e) && e.tightens === rule.id);
  // Refusing what it can't read is stricter than letting it through: offered when the rule lets it through.
  const unread = rule.uninspectable === "allow";
  // Checking responses is stricter than not: offered when the rule covers generation and doesn't check them.
  const outputs = coversGeneration(rule) && (rule.output?.mode ?? "off") === "off";
  // A rule that names a workload this release never reads refuses all of it once it blocks and refuses what it can't read.
  const warning = (v: Record<string, string | undefined>) => refusesWhole({ action: v.action || current, uninspectable: v.uninspectable || rule.uninspectable, workloads: rule.workloads }, "this workspace");
  ask({ title: `Tighten ${rule.name}`, description: "This workspace can make a platform rule stricter, never weaker.", fields: [
    // A rule that does not block has nothing else to tighten: its action is always chosen (only Block refuses what it can't read).
    // With responses to check as well, the input action may be kept.
    ...(options.length ? [{ name: "action", label: "On input", type: "select" as const, required: !outputs, value: options[options.length - 1] ?? "block", helpFor: warning,
      options: [...(outputs ? [{ value: "", label: `Keep: ${actionLabels[current]}` }] : []), ...options.map(a => ({ value: a, label: `${actionLabels[a]}: ${actionHelp[a]}` }))] }] : []),
    // Only a Block rule refuses: offered when the rule blocks, or is made to. A rule that already blocks has only this to tighten.
    // With responses to check as well, a rule that already blocks may keep letting unreadable content through.
    ...(unread ? [{ name: "uninspectable", label: "What it can't read", type: "select" as const, value: "deny", help: unreadableHelp, helpFor: warning, required: current === "block" && !outputs,
      visibleWhen: (all: Record<string, string | undefined>) => current === "block" || all.action === "block",
      options: [...(current === "block" && !outputs ? [] : [{ value: "", label: "Keep: let it through unread" }]), { value: "deny", label: "Refuse the request" }] }] : []),
    ...(outputs ? [{ name: "output", label: "On responses", type: "select" as const, value: options.length || unread ? "" : "monitor", help: outputHelp, required: !options.length && !unread,
      // A tightening that keeps everything would change nothing: then responses must be chosen.
      // A hidden "What it can't read" (shown only for a rule that blocks or is made to) counts for nothing.
      requiredWhen: (all: Record<string, string | undefined>) => !all.action && !((current === "block" || all.action === "block") && all.uninspectable),
      options: [...(options.length || unread ? [{ value: "", label: "Keep: responses are not checked" }] : []), { value: "monitor", label: "Monitor: record what responses contain, never change them" }] }] : []),
  ],
    submitLabel: "Tighten", successNotice: "Rule tightened.",
    run: (v, signal) => {
      const { input: _input, uninspectable: _unread, output: _output, ...kept } = existing ? toInput(existing) : {};
      const output = v.output ? { output: { mode: v.output } } : existing?.output ? { output: existing.output } : {};
      const action = v.action ? { input: { action: v.action } } : existing?.input?.action ? { input: { action: existing.input.action } } : {};
      const blocks = current === "block" || v.action === "block";
      const deny = (blocks && v.uninspectable === "deny") || existing?.uninspectable === "deny" ? { uninspectable: "deny" } : {};
      return guardrailWrite(() => save([...others.map(toInput), { ...kept, tightens: rule.id, ...action, ...deny, ...output }], signal), names);
    } });
}
/** What a tightening entry changes, in a few words. */
const tighteningSentence = (e: Tightening) => [
  ...(e.input?.action ? [`On input: ${actionLabels[e.input.action]}`] : []),
  ...(e.uninspectable === "deny" ? ["Refuses what it can't read"] : []),
  ...(e.output?.mode === "monitor" ? ["On responses: Monitor"] : []),
  ...(e.on_error === "fail_closed" ? ["Refuses the request if the rule can't run"] : []),
].join(" · ") || "Refuses the request if the rule can't run";

/** PUT a platform layer (type default or override) built from `from`: `local_only` is stated every time. */
export const putPlatformLayer = (path: string, from: RuleSet | null | undefined, localOnly: boolean, rules: Record<string, unknown>[], signal: AbortSignal) => api(path, { method: "PUT", body: { local_only: localOnly, expected: expectedOf(from), rules }, signal });
