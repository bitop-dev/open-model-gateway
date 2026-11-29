/*
 * Guardrails (#840, docs/guardrails-design.md §5): the rule layers of a
 * workspace and their management API. Phase 1 runs the pattern detector
 * inside the gateway (built-in secret shapes and custom patterns), on the
 * input of generation and embeddings requests, with monitor and block.
 * Patterns are configuration, shown only to the layer's readers of its
 * configuration (others see a count); matched text is never shown or sent.
 */
import { API, platformWorkspacePath, wsPath } from "./api";
import { parseCheckboxValues } from "./forms";

export type WorkspaceKind = "personal" | "team" | "project";
export type Layer = "type_default" | "workspace_override" | "workspace_local";
export type InputAction = "off" | "monitor" | "redact" | "block";
export type Protection = "secrets" | "personal_data" | "moderation" | "output_dlp" | "prompt_injection" | "custom";
export type Category = "secret" | "personal_data" | "moderation" | "prompt_injection" | "custom";
export type Workload = "generation" | "embeddings" | "rerank" | "systemone" | "audio_speech" | "images" | "audio_transcriptions" | "realtime";
export type InactiveReason = "egress_not_allowed" | "tightened_rule_missing" | "not_runnable";
export type Egress = "local" | "model" | "service";

/** #841: the personal-data kinds a personal-data rule looks for (it names at least one). */
export type Kind = "email" | "phone" | "card" | "iban" | "us_ssn" | "ip";
export const kinds: Kind[] = ["email", "phone", "card", "iban", "us_ssn", "ip"];
/** #843: what a model rule reads of a generation request. */
export type DetectorScope = "new_content" | "all";
/** #843: whether a workspace can use a model rule's detector model now, and the providers of its enabled routes (where the text goes). */
export type ModelStatus = { usable: boolean; reason: "missing" | "disabled" | "unsupported" | "not_available" | "no_route" | null; providers: string[] };
export type Detector = { kind: "pattern" | "systemone" | "llm_judge" | "external"; categories: Category[]; patterns?: string[]; pattern_count?: number; kinds?: Kind[]; egress?: Egress;
  /** #843: a model rule's detector model (a catalog name). */ model?: string; /** #843: the workspace's view only (the effective rules). */ model_status?: ModelStatus;
  /** #844: a judge rule's own rubric (category custom alone), shown where patterns are; `has_rubric` otherwise. */ rubric?: string; has_rubric?: boolean };
/** A stored rule of a layer. */
export type StoredRule = {
  id: string; name: string; protection: Protection; detector: Detector;
  input: { action: InputAction; redact_scope?: string }; output?: { mode: string }; on_error?: "fail_open" | "fail_closed";
  workloads?: Workload[]; uninspectable?: "allow" | "deny"; threshold?: number | null; timeout_ms?: number | null;
  /** #843: a model rule's scope (absent on a pattern rule). */ scope?: DetectorScope;
};
/** A local layer's entry that makes a platform rule stricter. */
export type Tightening = { id: string; tightens: string; input?: { action?: InputAction }; output?: { mode: string }; on_error?: "fail_open" | "fail_closed"; threshold?: number | null; /** Only ever deny: allow is never stricter (#841). */ uninspectable?: "deny"; /** #843: a model rule read in full; never back. */ scope?: "all" };
export type Entry = StoredRule | Tightening;
export type RuleSet = { id: string; layer: Layer; revision: number; local_only: boolean | null; rules: Entry[] };
/** An effective entry: a rule as it runs (tightened), with its provenance. */
export type EffectiveEntry = Partial<StoredRule> & {
  id: string; rule_set_id: string; revision: number; source: Layer; active: boolean; inactive_reason: InactiveReason | null;
  /** #845: a stop rule whose custom pattern this replica's stop window can't hold: it fails under its on_error instead of stopping. */
  output_inactive_reason?: "pattern_unbounded" | null;
  tightened_by?: string[]; tightens?: string;
};
export type WorkspaceGuardrails = {
  workspace_id: string; kind: WorkspaceKind; enforced: boolean; inspected_workloads: Workload[]; can_edit: boolean;
  platform: { source: "type_default" | "workspace_override"; rule_set: RuleSet | null }; egress: { local_only: boolean };
  local: RuleSet | null; effective: EffectiveEntry[];
};
export type DecisionTotal = { /** #842: input, or output for decisions on delivered responses (totalled apart). */ stage?: "input" | "output"; action: string; category: Category; kind?: Kind | null; /** Not readable (skipped) totals only: whether their rules refuse what they can't read, or let it through unread; null otherwise. */ refuses?: boolean | null; decisions: number; findings: number };
export type PlatformWorkspaceGuardrails = Omit<WorkspaceGuardrails, "can_edit" | "effective"> & {
  type_default: RuleSet | null; override: RuleSet | null; local_visible: boolean; effective: EffectiveEntry[] | null; decisions_this_month: DecisionTotal[];
};
export type TypeDefault = { kind: WorkspaceKind; rule_set: RuleSet | null; inspected_workloads: Workload[] };
export type DetectorInfo = { kind: Detector["kind"]; egress: Egress; available: boolean; categories: Category[]; input_actions: InputAction[]; output_modes: string[]; workloads: Workload[] };
export type Detectors = { detectors: DetectorInfo[]; inspected_workloads: Workload[] };

export const guardrailsPath = (ws: string) => `${wsPath(ws)}/guardrails`;
export const platformGuardrailsPath = (ws: string) => `${platformWorkspacePath(ws)}/guardrails`;
export const typeDefaultPath = (kind: WorkspaceKind) => `${API}/platform/workspace-types/${kind}/guardrails`;
export const detectorsPath = `${API}/platform/guardrails/detectors`;

export const isTightening = (e: Entry | EffectiveEntry): e is Tightening => "tightens" in e && !!e.tightens && !("protection" in e && e.protection);
/** #843: a rule a detector model decides (System One, the LLM judge): it sends the text it reads to that model. */
export const isModelRule = (e: Partial<StoredRule>) => e.detector?.kind === "systemone" || e.detector?.kind === "llm_judge";
/**
 * A stored rule this dashboard can't write back as it is (#843): a model
 * rule naming personal-data kinds (stored before 0106). A save of its layer would drop or change it, so the
 * layer is shown read-only.
 */
export const unwritable = (e: Entry) => !isTightening(e) && isModelRule(e) && (e.detector.kinds?.length ?? 0) > 0;

export const actionLabels: Record<InputAction, string> = { off: "Off", monitor: "Monitor", redact: "Redact", block: "Block" };
export const actionHelp: Record<InputAction, string> = { off: "Not checked on input.", monitor: "Recorded; the request goes on.", redact: "Matches are replaced before sending.", block: "The request is refused before anything is sent." };
export const protectionLabels: Record<Protection, string> = { secrets: "Secrets", personal_data: "Personal data", moderation: "Moderation", output_dlp: "Output DLP", prompt_injection: "Prompt injection", custom: "Custom patterns" };
export const sourceLabels: Record<Layer, string> = { type_default: "Workspace-type default", workspace_override: "Platform override", workspace_local: "This workspace" };
export const workloadLabels: Partial<Record<Workload, string>> = { generation: "Generation", embeddings: "Embeddings", images: "Image generation", audio_transcriptions: "Transcription", realtime: "Realtime" };
/** Workloads a rule may name whose content this release never reads (#841): a rule decides on them unread. */
export const unreadWorkloads: Workload[] = ["images", "audio_transcriptions", "realtime"];
const workloadNoun = (w: Workload) => workloadLabels[w]?.toLowerCase() ?? w.replace(/_/g, " ");
/**
 * What a Block rule naming never-read workloads does to all of them, said
 * before it is saved: with `deny` it refuses every request of each, so a
 * type default written that way switches the workload off for every
 * workspace of the kind (`audience`). `undefined` when it refuses none.
 */
export function refusesWhole(v: { action?: string; uninspectable?: string; workloads?: Workload[] }, audience: string): string | undefined {
  const unread = (v.workloads ?? []).filter(w => unreadWorkloads.includes(w));
  if (v.action !== "block" || (v.uninspectable ?? "deny") !== "deny" || unread.length === 0) return undefined;
  return `This refuses all ${list(unread.map(workloadNoun))} requests for ${audience}: their content is never read, so a Block rule that refuses what it can't read refuses every one.`;
}
export const inactiveLabels: Record<InactiveReason, string> = { egress_not_allowed: "Off: would send text out of the gateway", tightened_rule_missing: "Off: its platform rule was removed", not_runnable: "Needs a later release" };
/** Strictness of input actions, for the tighten-only choices. */
const strictness: InputAction[] = ["off", "monitor", "redact", "block"];
export const stricterActions = (current: InputAction, offered: InputAction[] = ["off", "monitor", "block"]) => offered.filter(a => strictness.indexOf(a) >= strictness.indexOf(current));

const list = (items: string[]) => items.length <= 1 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
/**
 * What a rule inspects and where it goes, in one sentence (design §5,
 * "Dashboard"). The pattern detector runs inside the gateway: nothing is sent
 * anywhere else.
 */
export function inspectionSentence(e: Partial<StoredRule>): string {
  if (e.input?.action === "off") return `Off: checks nothing on input.${outputNote(e)}`;
  if (isModelRule(e)) return modelSentence(e);
  const count = e.detector?.pattern_count ?? e.detector?.patterns?.length ?? 0, looks = looksFor(e);
  const secrets = "secrets (keys, tokens, private keys, connection strings)", custom = `matches of ${count === 1 ? "1 custom pattern" : `${count} custom patterns`}`;
  const personal = `personal data: ${list((e.detector?.kinds ?? []).map(kindNoun))}`;
  // Every category the rule checks (a rule written through the API may have several).
  const cats = e.detector?.categories ?? [];
  const parts = cats.length ? [...(cats.includes("personal_data") ? [personal] : []), ...(cats.includes("secret") ? [secrets] : []), ...(cats.includes("custom") ? [custom] : [])] : [];
  const what = parts.length ? list(parts) : looks === "personal" ? personal : looks === "both" ? `${secrets} and ${custom}` : looks === "custom" ? custom : secrets;
  const workloads = e.workloads ?? (e.input?.action === "redact" ? ["generation"] : ["generation", "embeddings"]), allow = e.uninspectable === "allow";
  // A redact rule enforces too: what it cannot read it cannot redact.
  const redact = e.input?.action === "redact", block = e.input?.action === "block" || redact;
  const read = workloads.filter(w => !unreadWorkloads.includes(w)), unread = workloads.filter(w => unreadWorkloads.includes(w));
  const scope = (e.input?.redact_scope ?? "user_text") as RedactScope;
  const how = redact ? `and replaces what it finds with [REDACTED:…] in ${redactScopeNouns[scope]} before anything is sent` : block ? "and refuses a request that has one" : e.input?.action === "monitor" ? "and records what it finds; the request goes on" : "";
  const looking = read.length ? `Looks for ${what} in the input of ${list(read.map(workloadNoun))} requests${how ? ` ${how}` : ""}.` : "";
  // Content it can't read: an image, audio or a document beside text, a native batch.
  const unreadable = !read.length ? "" : block && !allow ? " It also refuses a request it can't read (one with an image, audio or a document that isn't plain text), and a native batch when it is created."
    : block ? " A request with an image, audio or a document that isn't plain text goes on with its text checked, recorded as not readable. It still refuses a native batch when it is created: its lines are text a batch run in the gateway reads." : "";
  // Workloads whose content is never read.
  const never = !unread.length ? "" : ` ${list(unread.map(workloadNoun)).replace(/^./, c => c.toUpperCase())} requests are never read: ${block && !allow ? "it refuses every one" : block ? "it lets them through unread and records each as not readable" : "it records each as not readable; they go on"}.`;
  const egress = e.detector?.egress && e.detector.egress !== "local" ? "Text is sent out of the gateway to be checked." : "Checked inside the gateway; nothing is sent anywhere else.";
  // `on_error` covers only a rule that can't run at all (`onErrorHelp`).
  const failure = e.on_error === "fail_closed" ? " If the rule can't run, the request is refused." : e.on_error === "fail_open" ? " If the rule can't run, the request goes on and that is recorded." : "";
  return `${looking}${redact ? redactNote(scope) : ""}${unreadable}${never}${failure}${outputNote(e)} ${egress}`.trim();
}
/** #843: what a model rule looks for, by category (System One's fixed questions, `guardrails::systemone::question`). */
export const modelCategoryNouns: Partial<Record<Category, string>> = { moderation: "harmful content (hate, harassment, threats, self-harm, sexual content involving minors, instructions for serious crime)", prompt_injection: "prompt injection (text that tries to override or reveal the instructions it is sent with)", personal_data: "personal data about an identifiable person" };
export const modelCategoryLabels: Partial<Record<Category, string>> = { moderation: "Moderation", prompt_injection: "Prompt injection", personal_data: "Personal data" };
/** What each scope reads (design "Scope"), as a noun phrase. */
export const scopeNouns: Record<DetectorScope, string> = { new_content: "the user and tool text after the last assistant turn", all: "the user and tool text of every turn" };
/** What neither scope reads, in plain words: a client that writes its own history can put text there. */
export const neverRead = "No scope reads system or developer text, assistant text, an assistant turn's tool-call arguments, tool definitions or a trailing prefill: a client that writes its own history can place text where no rule of this kind reads it.";
/** Detector calls are billed (design "Billing"). */
export const billedNote = "Each check is a detector call billed to the requesting key (rules asking one model about the same text share one), also when the request is then refused.";
/** A fail-open model rule is advisory under load (design "A fail-open model rule is advisory under load"). */
export const failOpenNote = "When the detector can't answer, or the gateway's guardrail capacity or this workspace's share of it is full, the request goes on unjudged and that is recorded: under load the rule only advises, and a client can fill its own share to pass unjudged. Refusing the request is the setting that enforces.";
/** Why a workspace can't use a model rule's detector model now (`model_status.reason`). */
export const modelStatusReasons: Record<NonNullable<ModelStatus["reason"]>, string> = {
  missing: "its detector model is not in the catalog", disabled: "its detector model is disabled", unsupported: "its detector model doesn't serve this rule's detector (System One, or Chat Completions for a judge rule)",
  not_available: "this workspace can't use its detector model", no_route: "its detector model has no enabled route",
};
/** Where a model rule's text goes (#843): the model, and the providers of its routes when the view says (the workspace's rules in effect). */
export function egressSentence(e: Partial<StoredRule>): string {
  const model = e.detector?.model, providers = e.detector?.model_status?.providers ?? [];
  if (!model) return "Text is sent out of the gateway to a detector model this rule doesn't name: it can't run.";
  return `The text it reads is sent out of the gateway to ${model}${providers.length ? `, served by ${list(providers)}` : ""}.`;
}
/** A model rule's sentence: what it asks, about which text, what it does, what it never reads, and where the text goes. */
function modelSentence(e: Partial<StoredRule>): string {
  const cats = (e.detector?.categories ?? []).map(c => modelCategoryNouns[c] ?? c), scope = e.scope ?? "new_content";
  const workloads = e.workloads ?? ["generation", "embeddings"], read = [
    ...(workloads.includes("generation") ? [`${scopeNouns[scope]} of generation requests`] : []),
    ...(workloads.includes("embeddings") ? ["the input of embeddings requests"] : []),
  ];
  const how = e.input?.action === "block" ? "and refuses a request where it finds one" : "and records what it finds; the request goes on";
  const threshold = typeof e.threshold === "number" ? ` (found at a probability of ${e.threshold} or more)` : "";
  // A judge rule's own rubric (#844): what it flags is the rubric's, shown to its readers only.
  const own = e.detector?.kind === "llm_judge" && (e.detector.rubric !== undefined || e.detector.has_rubric);
  const flags = own ? (e.detector?.rubric ? `fall under its own rubric (“${e.detector.rubric}”)` : "fall under its own rubric") : `contain ${list(cats)}`;
  const asks = read.length ? `Asks ${e.detector?.model ?? "its detector model"} whether ${list(read)} ${flags}${threshold}, ${how}.` : "";
  const cost = scope === "all" ? " It reads every user and tool text of the conversation on every request, so its cost grows with the conversation." : " A client can place its own text before an assistant turn of its own, where this scope doesn't read it; All turns reads that too.";
  const failure = e.on_error === "fail_closed" ? " If the detector can't answer, the request is refused." : ` ${failOpenNote}`;
  // Content it can't read is decided by `uninspectable`, as for every rule.
  const unreadable = e.input?.action === "block" && e.uninspectable !== "allow" ? " It also refuses a request it can't read (one with an image, audio or a document that isn't plain text)." : "";
  return `${asks}${workloads.includes("generation") ? cost : ""}${unreadable}${outputNote(e)} ${neverRead} ${billedNote}${failure} ${egressSentence(e)}`.trim();
}

/**
 * What each output mode does (#842, #845; design §14 "Output monitor",
 * "Output blocking", "Output stopping"): what the client receives from
 * generation requests (the answer, the reasoning a Messages client is shown
 * and tool calls). Monitor records what it finds after the response; Stop
 * forwards text a holdback behind what it read and cuts the stream at a
 * finding; Block holds the whole response until it is checked. Stop and
 * Block act after the provider did the work: a cut or withheld response is
 * charged.
 */
export type OutputMode = "off" | "monitor" | "stop" | "block";
export const outputModeLabels: Record<OutputMode, string> = {
  off: "Off: responses are not checked",
  monitor: "Monitor: record what responses contain, never change them",
  stop: "Stop: cut a streamed response before what it finds (text arrives a holdback late, 512 bytes by default; tool calls only once the response ended)",
  block: "Block: hold each response until it is checked (clients see nothing until it ended); withhold it when the rule finds something",
};
export const outputHelp = "On generation requests (the answer, the reasoning a Messages client is shown and tool calls; up to the first 4 MiB of each response by default). Monitor records what it finds after each response and never changes, delays or refuses one. Stop forwards a stream's text about a holdback (512 bytes) behind what it has read and cuts the stream before any byte of what it finds leaves; tool calls are held whole until the response ended and was checked. Block holds each response until it ended and was checked, then sends it unchanged or withholds it. Stop and Block act after the provider generated the response: a cut or withheld response is still charged, and so is one withheld because the rule couldn't check it (“If the rule can't run”: Refuse). A non-streamed response is checked whole under both.";
export function outputNote(e: Partial<StoredRule>): string {
  const mode = (e.output?.mode ?? "off") as OutputMode;
  if (mode === "off") return "";
  const generation = (e.workloads ?? ["generation", "embeddings"]).includes("generation");
  if (!generation) return " Its check of responses doesn't apply: it covers no generation requests.";
  const notes: Record<OutputMode, string> = {
    off: "",
    monitor: " On responses: reads what the client receives from generation requests after each response and records what it finds; a response is never changed or refused.",
    stop: " On responses: forwards a stream's text a holdback behind what it read and cuts the stream before what it finds (tool calls only after the response ended and was checked); a cut response is still charged.",
    block: " On responses: holds each response until it ended and was checked, then sends it unchanged or withholds it; a withheld response is still charged.",
  };
  return notes[mode] ?? " On responses: a mode this release doesn't run.";
}
export type RedactScope = "user_text" | "latest_user_turn" | "all";
/** What each redact scope covers, as a noun phrase. */
export const redactScopeNouns: Record<RedactScope, string> = { user_text: "users' own text on every turn", latest_user_turn: "what users sent since the assistant last replied", all: "users' own text and tool results" };
/** The redact scopes in the rule dialog. */
export const redactScopeLabels: Record<RedactScope, string> = {
  user_text: "Users' own text, every turn (recommended: earlier turns stay the same, so the provider's cache keeps working)",
  latest_user_turn: "Only what users sent since the assistant last replied (earlier turns are sent as written)",
  all: "Users' own text and tool results (a placeholder in a file the agent read can be written back into the file)",
};
/** What a redact rule leaves as it is, in plain words (design §8). */
const redactNote = (scope: RedactScope) => ` It does not change assistant turns, tool calls (their ids, names and arguments)${scope === "all" ? "" : ", tool results"}, system text, thinking, tool definitions (descriptions and parameter schemas), stop sequences, the output format or a forced tool's name: what it finds there is sent as written and recorded as monitored.${scope === "latest_user_turn" ? " Earlier turns are sent as written, so a value seen before reaches the provider again." : ""} Only Block keeps a value it finds there from leaving. Nothing maps a placeholder back: replies may contain [REDACTED:…].`;
export const inspectedSentence = (workloads: Workload[]) => `Guardrails check the input of ${list(workloads.map(w => workloadLabels[w]?.toLowerCase() ?? w))} requests (also token counts and gateway-run batch lines). A rule may also name image generation, transcription and realtime, whose content is never read; other workloads (speech, rerank, video) are not checked. Response text is checked only by a rule with an output mode, on generation requests: Monitor records what it finds after each response and never changes one; Stop cuts a stream before what it finds; Block holds each response until it is checked (a cut or withheld response is still charged). A Block rule refuses a request it can't read (one with an image, audio or a document that isn't plain text, or any request of a workload that is never read) unless it lets such content through unread, recorded as not readable, and refuses a native batch when it is created whatever it says: a batch run in the gateway has each line checked. When the gateway is too busy to scan a request's input, or a custom pattern takes too long on it, the request is refused with a 503 under any rule, Monitor included. Only a model rule's own detector call can leave a request unjudged: when that call can't be made or fails, the rule does what it is set to do when it can't run (refuse the request, or let it go on and record that).`;
/**
 * What a rule's `on_error` covers (enforce.rs `failed`, design §4): only a
 * rule that can't run at all. A busy gateway or a spent check budget refuses
 * the request with a 503 whatever `on_error` says (a spent budget is the
 * input's own, so a retry of the same input meets it again).
 */
export const onErrorHelp = "Applies only when the rule can't run at all: a stored pattern that no longer compiles, or a rule that needs a later release. A request is never let through unchecked: when the gateway is too busy to check it, or a custom pattern takes too long on it, it is refused with a 503 under any rule, Monitor included.";
/** What a rule looks for, from its detector's categories (a rule written through the API may have both). */
export type LooksFor = "secrets" | "custom" | "both" | "personal";
export function looksFor(e: Partial<StoredRule>): LooksFor {
  if ((e.detector?.categories ?? []).includes("personal_data") || e.protection === "personal_data") return "personal";
  const c = e.detector?.categories ?? [], secret = c.includes("secret"), custom = c.includes("custom");
  return secret && custom ? "both" : custom ? "custom" : secret ? "secrets" : e.protection === "custom" ? "custom" : "secrets";
}
export const looksForLabels: Record<LooksFor, string> = { secrets: "Secrets", custom: "Custom patterns", both: "Secrets and custom patterns", personal: "Personal data" };
/** Each kind as a noun phrase (rule sentences) and what it matches (the rule dialog), as the gateway's kind table says (`guardrails::personal::KINDS`). */
export const kindNouns: Record<Kind, string> = { email: "email addresses", phone: "phone numbers", card: "payment card numbers", iban: "IBANs", us_ssn: "US Social Security numbers", ip: "public IP addresses" };
export const personalKindLabels: Record<Kind, string> = { email: "Email", phone: "Phone", card: "Payment card", iban: "IBAN", us_ssn: "US SSN", ip: "IP address" };
/** A kind's label, or the kind itself when this dashboard does not know it (a newer server). */
export const kindLabel = (k: string) => (personalKindLabels as Record<string, string | undefined>)[k] ?? k;
const kindNoun = (k: string) => (kindNouns as Record<string, string | undefined>)[k] ?? k;
export const kindMatches: Record<Kind, string> = {
  email: "Email addresses (local parts in Latin, Greek or Cyrillic letters), except at reserved example domains (example.com, .test, .invalid, .localhost), file names (logo@2x.png) and SSH remotes (git@host:org/repo, host:repo.git).",
  phone: "Phone numbers in international form (+ or 00, then 8 to 15 digits) or North American form with dashes, dots or parentheses ((415) 555-2671, 415-555-2671, 1-415-555-2671); fictional 555-01xx numbers and dates after a + (+2026-11-27) excepted. National formats outside North America are not covered.",
  card: "Payment card numbers of the major networks (Visa, Mastercard, Maestro, American Express, Discover, JCB, Diners Club, UnionPay, Mir): 13 to 19 digits, whole or in groups, with a valid check digit (Luhn).",
  iban: "International bank account numbers (IBAN), in either case, with the length of their country and a valid check (mod 97).",
  us_ssn: "US Social Security numbers written with dashes (123-45-6789), within the issued ranges. Other countries' identifiers are not built in: use a custom pattern.",
  ip: "Public IP addresses (IPv4, IPv6 and IPv4 written as IPv6) only: never loopback, private, link-local, shared, multicast, reserved or documentation addresses.",
};

const present = <T,>(key: string, value: T | null | undefined) => value === null || value === undefined ? {} : { [key]: value };
/**
 * The PUT body entry of a stored entry. The layer is replaced whole, so every
 * entry is sent again with every setting the server returned: a field left
 * out would take its default (an `on_error` its action's), not its stored
 * value.
 */
export function toInput(e: Entry): Record<string, unknown> {
  if (isTightening(e)) return { id: e.id, tightens: e.tightens, ...(e.input?.action ? { input: { action: e.input.action } } : {}), ...present("output", e.output), ...present("on_error", e.on_error), ...present("threshold", e.threshold), ...present("uninspectable", e.uninspectable), ...present("scope", e.scope) };
  const rule = e as StoredRule;
  return {
    id: rule.id, name: rule.name, protection: rule.protection,
    detector: { kind: rule.detector.kind, categories: rule.detector.categories, ...(rule.detector.patterns?.length ? { patterns: rule.detector.patterns } : {}), ...(rule.detector.kinds?.length ? { kinds: rule.detector.kinds } : {}), ...present("model", rule.detector.model), ...present("rubric", rule.detector.rubric) },
    // A model rule's scope: left out, it would be stored as new_content.
    ...present("scope", rule.scope),
    input: { action: rule.input.action, ...present("redact_scope", rule.input.redact_scope) }, ...present("output", rule.output), ...present("on_error", rule.on_error), ...present("workloads", rule.workloads),
    ...present("uninspectable", rule.uninspectable), ...present("threshold", rule.threshold), ...present("timeout_ms", rule.timeout_ms),
  };
}
/**
 * A rule's PUT entry from the rule dialog's values. Editing starts from the
 * stored rule (`base`, from `toInput`), so the settings the dialog does not
 * show keep their stored values.
 */
export function ruleInput(v: Record<string, string | undefined>, base?: Record<string, unknown>): Record<string, unknown> {
  if (v.detector === "systemone" || v.detector === "llm_judge") return modelRuleInput(v, base);
  const looks = (v.protection ?? "secrets") as LooksFor, patterns = (v.patterns ?? "").split("\n").map(p => p.trim()).filter(Boolean);
  const workloads = v.workloads ? parseCheckboxValues(v.workloads) : [];
  const { on_error: _stored, ...kept } = base ?? {};
  // The stored detector and protection are kept unless what the rule looks
  // for, or its patterns, changed: the server stores protection and
  // categories independently, and a rebuilt detector could drop either.
  // Stored patterns are compared as the dialog shows them (trimmed, one per
  // line), so a pattern stored through the API with spaces is kept as stored.
  const stored = base?.detector as { categories?: Category[]; patterns?: string[]; kinds?: Kind[] } | undefined;
  const chosen = looks === "personal" && v.kinds ? (parseCheckboxValues(v.kinds) as Kind[]) : [];
  const ordered = kinds.filter(k => chosen.includes(k));
  const same = !!stored && looksFor({ detector: stored as Detector, protection: base?.protection as Protection }) === looks
    && (looks === "personal" ? JSON.stringify(kinds.filter(k => (stored.kinds ?? []).includes(k))) === JSON.stringify(ordered)
      : looks === "secrets" || JSON.stringify((stored.patterns ?? []).map(p => p.trim()).filter(Boolean)) === JSON.stringify(patterns));
  // A personal-data rule written through the API with other categories too
  // keeps them: only its kinds change.
  const detector = same ? stored
    : looks === "personal" ? { ...(stored?.categories?.includes("personal_data") ? stored : { kind: "pattern", categories: ["personal_data"] }), kinds: ordered }
      : { kind: "pattern", categories: looks === "both" ? ["secret", "custom"] : [looks === "custom" ? "custom" : "secret"], ...(looks !== "secrets" ? { patterns } : {}) };
  const protection = same ? base!.protection : looks === "personal" ? (stored?.categories?.includes("personal_data") ? base!.protection : "personal_data") : looks === "secrets" ? "secrets" : looks === "custom" ? "custom" : (base?.protection ?? "custom");
  return {
    ...kept, name: (v.name ?? "").trim(), protection, detector,
    input: { ...(base?.input as object | undefined), action: v.action, ...(v.action === "redact" && v.redact_scope ? { redact_scope: v.redact_scope } : {}) }, ...(v.on_error ? { on_error: v.on_error } : {}), ...(workloads.length ? { workloads } : {}),
    // The dialog's output mode: a new rule leaves out the default (off); an edited one sends what is chosen.
    ...(v.output && (base || v.output !== "off") ? { output: { mode: v.output } } : {}),
    // A new rule leaves out the default (deny); an edited one sends what is chosen.
    ...(v.uninspectable && (base || v.uninspectable !== "deny") ? { uninspectable: v.uninspectable } : {}),
  };
}

/** The categories a System One rule asks about, in the order the dialog offers them. */
export const systemoneCategories: Category[] = ["moderation", "prompt_injection", "personal_data"];
/**
 * A model rule's PUT entry from the rule dialog (#843, #844): System One or
 * the LLM judge, its model, categories (or a judge rule's own rubric, for
 * custom alone), action, output mode, threshold, timeout and scope. Its
 * protection is one of its categories: the stored one while it still is,
 * else the first chosen.
 */
function modelRuleInput(v: Record<string, string | undefined>, base?: Record<string, unknown>): Record<string, unknown> {
  const judge = v.detector === "llm_judge", own = judge && v.judge_looks === "custom";
  const chosen = parseCheckboxValues(v.categories ?? "[]"), categories: Category[] = own ? ["custom"] : systemoneCategories.filter(c => chosen.includes(c));
  const stored = base?.protection as Category | undefined, workloads = v.workloads ? parseCheckboxValues(v.workloads) : [];
  const model = (judge ? v.judge_model : v.model) ?? "";
  return {
    ...(base?.id ? { id: base.id } : {}), name: (v.name ?? "").trim(), protection: own ? "custom" : stored && categories.includes(stored) ? stored : categories[0],
    detector: { kind: judge ? "llm_judge" : "systemone", categories, model: model.trim(), ...(own ? { rubric: (v.rubric ?? "").trim() } : {}) },
    // The dialog's output mode: a new rule leaves out the default (off); an edited one sends what is chosen.
    input: { action: v.model_action }, ...(v.model_output && (base || v.model_output !== "off") ? { output: { mode: v.model_output } } : base?.output ? { output: base.output } : {}), scope: v.scope || "new_content",
    ...(v.threshold ? { threshold: Number(v.threshold) } : {}), ...(v.timeout_ms ? { timeout_ms: Number(v.timeout_ms) } : {}),
    ...(v.on_error ? { on_error: v.on_error } : {}), ...(workloads.length ? { workloads } : {}),
    ...(v.uninspectable && (base || v.uninspectable !== "deny") ? { uninspectable: v.uninspectable } : {}),
  };
}
/** A threshold as the server reads it: 0 to 1, in thousandths. */
export const thresholdError = (v: string) => /^(0(\.\d{1,3})?|1(\.0{1,3})?)$/.test(v.trim()) ? undefined : "Enter a number from 0 to 1, with at most three decimals.";

const order = <T extends string>(values: readonly T[]) => (v: T | undefined) => v === undefined ? -1 : values.indexOf(v);
const actionRank = order(strictness), outputRank = order(["off", "monitor", "stop", "block"] as const), errorRank = order(["fail_open", "fail_closed"] as const);
/**
 * A tightening entry (PUT shape) against its live platform rule: the
 * settings that are not weaker than the rule's, as the server accepts them
 * (`write.rs` `loosens` refuses only a strictly weaker one; an equal one
 * still holds the workspace's level if the platform later lowers its rule),
 * or `null` when none is left.
 */
export function stricterPart(t: Record<string, unknown>, base: StoredRule): Record<string, unknown> | null {
  const input = (t.input as { action?: InputAction } | undefined)?.action, output = (t.output as { mode?: string } | undefined)?.mode as "off" | "monitor" | "stop" | "block" | undefined;
  const onError = t.on_error as "fail_open" | "fail_closed" | undefined, threshold = t.threshold as number | undefined;
  // Redact applies only while the platform rule covers generation alone (the server then runs the rule as the platform set it),
  // and never to a model rule, whose detector monitors or blocks (#843); nor does a stop of a model rule's responses (#844).
  const model = isModelRule(base), redactable = !model && (base.workloads ?? ["generation", "embeddings"]).every(w => w === "generation");
  const keep = {
    ...(input !== undefined && actionRank(input) >= actionRank(base.input.action) && (input !== "redact" || redactable) ? { input: { action: input } } : {}),
    ...(output !== undefined && (!model || output !== "stop") && outputRank(output) >= outputRank((base.output?.mode ?? "off") as "off") ? { output: { mode: output } } : {}),
    // A model rule read in full; a scope on a pattern rule does not apply.
    ...(t.scope === "all" && model ? { scope: "all" } : {}),
    ...(onError !== undefined && base.on_error !== undefined && errorRank(onError) >= errorRank(base.on_error) ? { on_error: onError } : {}),
    // A threshold for a rule that does not score is refused (`write.rs`).
    ...(threshold !== undefined && base.threshold !== null && base.threshold !== undefined && threshold <= base.threshold ? { threshold } : {}),
    // deny is never weaker than the rule's value; allow is never sent.
    ...(t.uninspectable === "deny" ? { uninspectable: "deny" } : {}),
  };
  return Object.keys(keep).length ? { ...(t.id ? { id: t.id } : {}), tightens: t.tightens, ...keep } : null;
}
/** Plain messages for the reasons a guardrail write is refused. */
export const refusalMessages: Record<string, string> = {
  guardrail_loosen_not_allowed: "A local rule can only make a platform rule stricter, never weaker.",
  guardrail_egress_not_allowed: "This workspace's platform rules keep text inside the gateway, so this rule isn't allowed.",
  guardrail_detector_unavailable: "That option isn't available in this release, or not for these requests (responses are checked on generation requests only).",
  guardrail_pattern_invalid: "A pattern doesn't compile within the limits. Check it and try again.",
  guardrail_pattern_unbounded: "A custom pattern of this rule can match more than the stop window reads at once (its repetitions are unbounded, or longer than about the holdback): bound it, or choose Block on responses.",
  guardrail_redact_generation_only: "A redact rule can only cover generation requests: untick the other request types.",
  guardrail_layer_changed: "This changed since you opened it. The page now shows the current rules: check them and try again.",
};
