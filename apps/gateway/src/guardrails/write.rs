//! Guardrail layer writes: the PUT wire format and what phase 1 accepts
//! (docs/guardrails-design.md §5); see [`super::policy`] for the model.
use super::policy::*;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use uuid::Uuid;

mod model;
pub use model::valid_model_name;
use model::*;
// --- Wire format -------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DetectorIn {
    kind: String,
    categories: Vec<String>,
    #[serde(default, deserialize_with = "not_null")]
    patterns: Option<Vec<String>>,
    #[serde(default, deserialize_with = "not_null")]
    kinds: Option<Vec<String>>,
    /// A model rule's detector model: a public model name (#843).
    #[serde(default, deserialize_with = "not_null")]
    model: Option<String>,
    /// An LLM-judge rule's own rubric, for `custom` alone (#844, 0105).
    #[serde(default, deserialize_with = "not_null")]
    rubric: Option<String>,
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct InputIn {
    #[serde(default, deserialize_with = "not_null")]
    action: Option<String>,
    #[serde(default, deserialize_with = "not_null")]
    redact_scope: Option<String>,
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct OutputIn {
    #[serde(default, deserialize_with = "not_null")]
    mode: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryIn {
    #[serde(default, deserialize_with = "not_null")]
    id: Option<Uuid>,
    #[serde(default, deserialize_with = "not_null")]
    tightens: Option<Uuid>,
    #[serde(default, deserialize_with = "not_null")]
    name: Option<String>,
    #[serde(default, deserialize_with = "not_null")]
    protection: Option<String>,
    #[serde(default, deserialize_with = "object")]
    detector: Option<DetectorIn>,
    #[serde(default, deserialize_with = "object")]
    input: Option<InputIn>,
    #[serde(default, deserialize_with = "object")]
    output: Option<OutputIn>,
    #[serde(default, deserialize_with = "supplied")]
    threshold: Option<Option<f64>>,
    #[serde(default, deserialize_with = "not_null")]
    on_error: Option<String>,
    #[serde(default, deserialize_with = "supplied")]
    timeout_ms: Option<Option<u32>>,
    #[serde(default, deserialize_with = "not_null")]
    workloads: Option<Vec<String>>,
    #[serde(default, deserialize_with = "not_null")]
    uninspectable: Option<String>,
    /// What a model rule reads: `new_content` (the default) or `all`; a
    /// tightening may name only `all`.
    #[serde(default, deserialize_with = "not_null")]
    scope: Option<String>,
}
/// An optional object field: present means a JSON object (never null, never a
/// positional array, which serde would otherwise read into a struct).
fn object<'de, D: serde::Deserializer<'de>, T: serde::de::DeserializeOwned>(
    d: D,
) -> Result<Option<T>, D::Error> {
    let map = serde_json::Map::<String, Value>::deserialize(d)?;
    T::deserialize(Value::Object(map))
        .map(Some)
        .map_err(serde::de::Error::custom)
}
/// An optional field that, when present, is not null (absent is `None`).
fn not_null<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)?
        .map(Some)
        .ok_or_else(|| serde::de::Error::custom("null where a value is required"))
}
fn supplied<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

/// The body of a layer's PUT. `local_only` is required on platform layers and
/// refused on a local one. `expected` is required: the layer the body was
/// built from (`null`: no layer), checked by [`LayerIn::built_from`] under
/// the write lock, so a body built from an older layer never replaces a newer
/// one. Its absence is refused by the handler after authorization (a caller
/// who may not write is told so first). Only a JSON object: a positional
/// array is refused.
pub struct LayerIn {
    local_only: Option<Option<bool>>,
    expected: Option<Option<Expected>>,
    rules: Vec<Value>,
}
/// A layer as a writer last read it: its id and revision. Both are compared:
/// an override removed and created again starts its revisions over, under a
/// new id.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub rule_set_id: Uuid,
    /// A stored layer's revision starts at 1.
    #[serde(deserialize_with = "revision")]
    pub revision: i64,
}
fn revision<'de, D: serde::Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    let r = i64::deserialize(d)?;
    if r >= 1 {
        Ok(r)
    } else {
        Err(serde::de::Error::custom("a revision is at least 1"))
    }
}
impl Expected {
    /// Whether `current` (the layer as stored now, read in the write
    /// transaction) is the layer this names; `None` names no layer.
    pub fn matches(expected: Option<Self>, current: Option<&RuleSet>) -> bool {
        match (expected, current) {
            (None, None) => true,
            (Some(e), Some(c)) => e.rule_set_id == c.id && e.revision == c.revision,
            _ => false,
        }
    }
}
impl<'de> Deserialize<'de> for LayerIn {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let map = serde_json::Map::<String, Value>::deserialize(d)?;
        let fields =
            LayerFields::deserialize(Value::Object(map)).map_err(serde::de::Error::custom)?;
        Ok(Self {
            local_only: fields.local_only,
            expected: fields.expected,
            rules: fields.rules,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LayerFields {
    /// Required on platform layers, refused on a local one; null is refused.
    #[serde(default, deserialize_with = "supplied")]
    local_only: Option<Option<bool>>,
    /// Required; null names no layer.
    #[serde(default, deserialize_with = "supplied")]
    expected: Option<Option<Expected>>,
    rules: Vec<Value>,
}

impl LayerIn {
    /// Whether the body was built from `current`, the layer as stored now;
    /// `None` when the body names no `expected` at all.
    pub fn built_from(&self, current: Option<&RuleSet>) -> Option<bool> {
        self.expected.map(|e| Expected::matches(e, current))
    }
    /// The ids the body names (to tell its own rules from other layers').
    pub fn ids(&self) -> Vec<Uuid> {
        self.rules
            .iter()
            .filter_map(|r| r.get("id")?.as_str()?.parse().ok())
            .collect()
    }

    /// The detector models the body's rules name (to check before
    /// validating, as patterns are compiled): only well-formed names
    /// ([`valid_model_name`]), so nothing else is ever bound to a query;
    /// `validate` refuses the rest.
    pub fn models(&self) -> BTreeSet<String> {
        self.rules
            .iter()
            .take(MAX_RULES)
            .filter_map(|r| r.get("detector")?.get("model")?.as_str())
            .filter(|m| valid_model_name(m))
            .map(str::to_owned)
            .collect()
    }

    /// The first `limit` custom pattern strings, in body order (the order in
    /// which `validate` reaches them).
    pub fn patterns(&self, limit: usize) -> Vec<String> {
        self.rules
            .iter()
            .filter_map(|r| r.get("detector")?.get("patterns")?.as_array())
            .flatten()
            .filter_map(|p| Some(p.as_str()?.to_owned()))
            .take(limit)
            .collect()
    }
}

fn name_of<T: Copy>(parse: fn(&str) -> Option<T>, v: &str) -> Result<T, Refusal> {
    parse(v).ok_or(Refusal::Invalid)
}
fn valid_name(n: &str) -> bool {
    let len = n.chars().count();
    (1..=100).contains(&len) && !n.trim().is_empty() && !n.chars().any(char::is_control)
}
fn threshold(v: f64) -> Result<Threshold, Refusal> {
    let t = (v * 1000.0).round();
    if !(0.0..=1.0).contains(&v) || ((v * 1000.0) - t).abs() > 1e-6 {
        return Err(Refusal::Invalid);
    }
    Ok(t as Threshold)
}
fn needs<T: PartialEq>(allowed: &[T], v: &T) -> Result<(), Refusal> {
    if allowed.contains(v) {
        Ok(())
    } else {
        Err(Refusal::DetectorUnavailable)
    }
}

/// A personal-data rule's kinds: at least one, each once; no other rule
/// names any.
fn kinds_of(
    listed: Vec<String>,
    categories: &BTreeSet<Category>,
) -> Result<BTreeSet<Kind>, Refusal> {
    let kinds = listed
        .iter()
        .map(|k| name_of(Kind::parse, k))
        .collect::<Result<BTreeSet<_>, _>>()?;
    if kinds.len() != listed.len()
        || categories.contains(&Category::PersonalData) != !kinds.is_empty()
    {
        return Err(Refusal::Invalid);
    }
    Ok(kinds)
}

fn parse_rule(e: EntryIn) -> Result<Rule, Refusal> {
    let name = e.name.filter(|n| valid_name(n)).ok_or(Refusal::Invalid)?;
    let protection = name_of(
        Protection::parse,
        e.protection.as_deref().ok_or(Refusal::Invalid)?,
    )?;
    let d = e.detector.ok_or(Refusal::Invalid)?;
    let kind = name_of(DetectorKind::parse, &d.kind)?;
    let categories = d
        .categories
        .iter()
        .map(|c| name_of(Category::parse, c))
        .collect::<Result<BTreeSet<_>, _>>()?;
    if categories.is_empty() || categories.len() != d.categories.len() {
        return Err(Refusal::Invalid);
    }
    let rubric = model::rubric_of(kind, d.rubric, &categories)?;
    // Before the pattern checks: `custom` and `secret` are pattern categories
    // a model detector has no question for (#843), except a judge rule's
    // `custom` by a rubric of its own (#844).
    if kind.model()
        && rubric.is_none()
        && !categories
            .iter()
            .all(|c| model_categories(kind).contains(c))
    {
        return Err(Refusal::DetectorField(DetectorField::Categories));
    }
    let input = e.input.unwrap_or_default();
    let input_action = name_of(
        InputAction::parse,
        input.action.as_deref().ok_or(Refusal::Invalid)?,
    )?;
    let redact_scope = input
        .redact_scope
        .as_deref()
        .map_or(Ok(RedactScope::UserText), |v| {
            name_of(RedactScope::parse, v)
        })?;
    let output_mode = e
        .output
        .and_then(|o| o.mode)
        .as_deref()
        .map_or(Ok(OutputMode::Off), |v| name_of(OutputMode::parse, v))?;
    let on_error = e.on_error.as_deref().map_or(
        // Block and redact rules fail closed, monitor rules open (§4).
        Ok(
            if input_action >= InputAction::Redact || output_mode >= OutputMode::Stop {
                OnError::FailClosed
            } else {
                OnError::FailOpen
            },
        ),
        |v| name_of(OnError::parse, v),
    )?;
    let workloads = workloads_of(e.workloads, input_action)?;
    let uninspectable = e
        .uninspectable
        .as_deref()
        .map_or(Ok(Uninspectable::Deny), |v| {
            name_of(Uninspectable::parse, v)
        })?;
    let threshold = e.threshold.flatten().map(threshold).transpose()?;
    let timeout_ms = e.timeout_ms.flatten();
    if timeout_ms.is_some_and(|t| !(1..=30_000).contains(&t)) {
        return Err(Refusal::Invalid);
    }
    let patterns = d.patterns.unwrap_or_default();
    // Custom rules carry their patterns, or (a judge rule) a rubric; built-in
    // categories carry none.
    if rubric.is_some() && !patterns.is_empty()
        || rubric.is_none() && categories.contains(&Category::Custom) != !patterns.is_empty()
    {
        return Err(Refusal::Invalid);
    }
    // A model rule asks about personal data as a whole: it names no kinds.
    let kinds = match d.kinds {
        Some(listed) if kind.model() && !listed.is_empty() => return Err(Refusal::Invalid),
        _ if kind.model() => BTreeSet::new(),
        listed => kinds_of(listed.unwrap_or_default(), &categories)?,
    };
    if patterns.len() > MAX_PATTERNS
        || patterns
            .iter()
            .any(|p| p.is_empty() || p.len() > MAX_PATTERN_BYTES)
    {
        return Err(Refusal::Invalid);
    }
    if kind == DetectorKind::Pattern && (threshold.is_some() || timeout_ms.is_some()) {
        // The pattern detector neither scores nor waits.
        return Err(Refusal::Invalid);
    }
    let (reference, scope, threshold) = model_fields(kind, d.model, e.scope, threshold)?;
    Ok(Rule {
        name,
        protection,
        detector: Detector {
            reference,
            scope,
            rubric,
            ..Detector::written(kind, categories, patterns, kinds)
        },
        input_action,
        redact_scope,
        output_mode,
        threshold,
        on_error,
        timeout_ms,
        workloads,
        uninspectable,
    })
}

/// A rule's workloads: each once, at least one. Without them a redact rule
/// covers generation only (the one workload whose text it can rewrite);
/// others cover generation and embeddings.
fn workloads_of(
    listed: Option<Vec<String>>,
    input_action: InputAction,
) -> Result<BTreeSet<Workload>, Refusal> {
    Ok(match listed {
        None if input_action == InputAction::Redact => BTreeSet::from([Workload::Generation]),
        None => BTreeSet::from([Workload::Generation, Workload::Embeddings]),
        Some(list) => {
            let set = list
                .iter()
                .map(|w| name_of(Workload::parse, w))
                .collect::<Result<BTreeSet<_>, _>>()?;
            if set.is_empty() || set.len() != list.len() {
                return Err(Refusal::Invalid);
            }
            set
        }
    })
}

fn parse_tightening(e: &EntryIn) -> Result<Tightening, Refusal> {
    if e.name.is_some()
        || e.protection.is_some()
        || e.detector.is_some()
        || e.timeout_ms.is_some()
        || e.workloads.is_some()
        || e.input.as_ref().is_some_and(|i| i.redact_scope.is_some())
    {
        // A tightening entry names only what it tightens.
        return Err(Refusal::Invalid);
    }
    let t = Tightening {
        input_action: e
            .input
            .as_ref()
            .and_then(|i| i.action.as_deref())
            .map(|v| name_of(InputAction::parse, v))
            .transpose()?,
        output_mode: e
            .output
            .as_ref()
            .and_then(|o| o.mode.as_deref())
            .map(|v| name_of(OutputMode::parse, v))
            .transpose()?,
        on_error: e
            .on_error
            .as_deref()
            .map(|v| name_of(OnError::parse, v))
            .transpose()?,
        threshold: e.threshold.flatten().map(threshold).transpose()?,
        uninspectable: e
            .uninspectable
            .as_deref()
            .map(|v| name_of(Uninspectable::parse, v))
            .transpose()?,
        scope: e
            .scope
            .as_deref()
            .map(|v| name_of(DetectorScope::parse, v))
            .transpose()?,
    };
    if t == Tightening::default() {
        return Err(Refusal::Invalid);
    }
    Ok(t)
}

/// The refusal of a rule this release cannot write (after the egress
/// check): one it cannot run, a redact rule on a workload other than
/// generation, or a stop rule whose patterns its window cannot hold.
pub(crate) fn availability(r: &Rule) -> Result<(), Refusal> {
    runnable(r)?;
    if r.input_action == InputAction::Redact && !redacts_only_generation(r) {
        return Err(Refusal::RedactGenerationOnly);
    }
    // Only generation has output checks: an output mode on a rule without
    // it would be stored and never run.
    if r.output_mode != OutputMode::Off && !r.workloads.contains(&Workload::Generation) {
        return Err(Refusal::DetectorUnavailable);
    }
    if r.output_mode == OutputMode::Stop && !stops_within(r) {
        return Err(Refusal::PatternUnbounded);
    }
    Ok(())
}

/// A tightening to `stop` needs its platform rule's patterns to fit the
/// window (`stops_within`).
fn stop_tightening(base: &Rule, t: &Tightening) -> Result<(), Refusal> {
    if t.output_mode == Some(OutputMode::Stop) && !stops_within(base) {
        return Err(Refusal::PatternUnbounded);
    }
    Ok(())
}

/// The refusal of a rule this release cannot run. A stored redact rule that
/// names another workload (never written through the API) still runs: it
/// redacts generation requests and blocks what it finds in any other
/// (`Policy::decide`), so it never falls to a `fail_open` that would send
/// the request unscanned.
pub(crate) fn runnable(r: &Rule) -> Result<(), Refusal> {
    match r.detector.kind {
        super::policy::DetectorKind::Systemone => systemone_runnable(r),
        super::policy::DetectorKind::LlmJudge => judge_runnable(r),
        _ => pattern_runnable(r),
    }
}

/// [`runnable`] for a pattern rule (and a detector this release lacks,
/// which `available::DETECTORS` refuses).
fn pattern_runnable(r: &Rule) -> Result<(), Refusal> {
    needs(available::DETECTORS, &r.detector.kind)?;
    needs(available::PROTECTIONS, &r.protection)?;
    for c in &r.detector.categories {
        needs(available::CATEGORIES, c)?;
    }
    needs(available::INPUT_ACTIONS, &r.input_action)?;
    needs(available::OUTPUT_MODES, &r.output_mode)?;
    for w in &r.workloads {
        needs(available::WORKLOADS, w)?;
    }
    needs(available::UNINSPECTABLE, &r.uninspectable)
}

/// What a write is checked against.
pub struct WriteContext<'a> {
    pub layer: Layer,
    /// The workspace's current platform layer (local writes only).
    pub platform: Option<&'a RuleSet>,
    /// The layer's own current entries, whose ids a PUT may keep.
    pub current: Option<&'a RuleSet>,
    /// Ids of rules in other layers, which a PUT may not take over.
    pub foreign_ids: &'a HashSet<Uuid>,
    /// Compiles a custom pattern within the limits.
    pub compile: &'a dyn Fn(&str) -> bool,
    /// Whether a model is one a rule of the detector may name (#843): in the
    /// catalog and serving the detector's protocol (`Some`), and whether it
    /// is enabled. Whether a workspace may use it is not checked here: the
    /// effective view marks a rule whose model a workspace cannot use, and
    /// the rule then fails under its `on_error`.
    pub model: &'a dyn Fn(&str, DetectorKind) -> Option<bool>,
}

/// Validate a layer's PUT body into its entries (new ids for new entries) and
/// `local_only`.
pub fn validate(
    body: LayerIn,
    cx: &WriteContext<'_>,
) -> Result<(Option<bool>, Vec<StoredRule>), Refusal> {
    let platform_layer = cx.layer != Layer::WorkspaceLocal;
    // A PUT replaces the whole layer, so a platform layer states `local_only`
    // every time: an omission never lifts an egress restriction by accident.
    let local_only = match (platform_layer, body.local_only) {
        (true, Some(Some(v))) => Some(v),
        (true, None) | (_, Some(None)) | (false, Some(Some(_))) => return Err(Refusal::Invalid),
        (false, None) => None,
    };
    if body.rules.len() > MAX_RULES {
        return Err(Refusal::Invalid);
    }
    // Under a platform's `local_only`, no rule may send text out.
    let egress_closed = if platform_layer {
        local_only == Some(true)
    } else {
        cx.platform.and_then(|p| p.local_only) == Some(true)
    };
    let own: HashSet<Uuid> = cx
        .current
        .map(|s| s.rules.iter().map(|r| r.id).collect())
        .unwrap_or_default();
    let platform_rules: BTreeMap<Uuid, &Rule> = cx
        .platform
        .map(|p| {
            p.rules
                .iter()
                .filter_map(|r| match &r.entry {
                    Entry::Rule(rule) => Some((r.id, rule.as_ref())),
                    Entry::Tightens(..) => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let mut seen = HashSet::new();
    let mut tightened = HashSet::new();
    let mut patterns = 0usize;
    let mut out = Vec::new();
    for raw in body.rules {
        if !raw.is_object() {
            return Err(Refusal::Invalid);
        }
        let e: EntryIn = serde_json::from_value(raw).map_err(|_| Refusal::Invalid)?;
        let id = match e.id {
            Some(id) if own.contains(&id) => id,
            Some(id) if platform_rules.contains_key(&id) => {
                return Err(Refusal::LoosenNotAllowed(id));
            }
            Some(id) if cx.foreign_ids.contains(&id) => return Err(Refusal::Invalid),
            Some(_) => return Err(Refusal::Invalid),
            None => Uuid::now_v7(),
        };
        if !seen.insert(id) {
            return Err(Refusal::Invalid);
        }
        let entry = match e.tightens {
            Some(target) => {
                if platform_layer {
                    return Err(Refusal::Invalid);
                }
                let t = parse_tightening(&e)?;
                let base = platform_rules.get(&target).ok_or(Refusal::Invalid)?;
                if !tightened.insert(target) {
                    return Err(Refusal::Invalid);
                }
                tightening_fits(base, &t, target)?;
                Entry::Tightens(target, t)
            }
            None => {
                // A model rule's own fields are refused after egress: under
                // `local_only` the stronger reason wins for a rule that could
                // never be allowed (a shape error still comes first).
                let sends_out = e
                    .detector
                    .as_ref()
                    .and_then(|d| DetectorKind::parse(&d.kind))
                    .is_some_and(|k| k.egress() != Egress::Local);
                let rule = match parse_rule(e) {
                    Err(Refusal::DetectorField(_)) if egress_closed && sends_out => {
                        return Err(Refusal::EgressNotAllowed);
                    }
                    parsed => parsed?,
                };
                if egress_closed && rule.detector.kind.egress() != Egress::Local {
                    return Err(Refusal::EgressNotAllowed);
                }
                if rule.detector.kind.model() {
                    model_rule_fits(&rule, id, platform_layer, cx)?;
                }
                availability(&rule)?;
                patterns += rule.detector.patterns.len();
                if patterns > MAX_PATTERNS {
                    return Err(Refusal::Invalid);
                }
                if !rule.detector.patterns.iter().all(|p| (cx.compile)(p)) {
                    return Err(Refusal::PatternInvalid);
                }
                Entry::Rule(Box::new(rule))
            }
        };
        out.push(StoredRule { id, entry });
    }
    keeps_unwritable(cx, &seen)?;
    Ok((local_only, out))
}

/// Whether every custom pattern of a rule fits a `stop` window of this
/// replica's holdback (one that does not parse is the compile check's
/// `guardrail_pattern_invalid`). Replicas may differ: the engine checks
/// again when it reads a window, and a rule that does not fit fails under
/// its `on_error`.
pub(crate) fn stops_within(r: &Rule) -> bool {
    let holdback = super::stop::holdback();
    r.detector
        .patterns
        .iter()
        .all(|p| super::stop::fits(p, holdback) || !super::patterns::parses(p))
}

/// Whether a tightening entry fits the platform rule it names: an action and
/// output mode this release provides and the rule's detector takes (a model
/// rule is never redacted), a scope and a threshold of a model rule only,
/// redaction of a generation-only rule only, nothing weaker, and for `stop`
/// patterns its window holds.
fn tightening_fits(base: &Rule, t: &Tightening, target: Uuid) -> Result<(), Refusal> {
    if t.input_action
        .is_some_and(|a| !available::INPUT_ACTIONS.contains(&a))
        || t.output_mode
            .is_some_and(|m| !available::OUTPUT_MODES.contains(&m))
    {
        return Err(Refusal::DetectorUnavailable);
    }
    if t.input_action
        .is_some_and(|a| !base.detector.kind.input_actions().contains(&a))
    {
        return Err(Refusal::DetectorField(DetectorField::InputAction));
    }
    if t.output_mode
        .is_some_and(|m| !base.detector.kind.output_modes().contains(&m))
    {
        // An output mode the rule's detector does not run (a model rule
        // reads input only): it would leave the rule one this release
        // cannot run.
        return Err(Refusal::DetectorField(DetectorField::OutputMode));
    }
    if t.scope.is_some() && !base.detector.kind.model() {
        return Err(Refusal::DetectorField(DetectorField::Scope));
    }
    if t.input_action == Some(InputAction::Redact) && !redacts_only_generation(base) {
        return Err(Refusal::RedactGenerationOnly);
    }
    if t.threshold.is_some() && base.threshold.is_none() {
        // A threshold for a rule whose detector does not score.
        return Err(Refusal::Invalid);
    }
    if loosens(base, t) {
        return Err(Refusal::LoosenNotAllowed(target));
    }
    stop_tightening(base, t)
}

/// Whether a rule names generation and no other workload (the only one a
/// redact action can rewrite).
fn redacts_only_generation(r: &Rule) -> bool {
    r.workloads.iter().all(|w| *w == Workload::Generation)
}

/// Whether a tightening entry would make its platform rule weaker anywhere.
/// `uninspectable: allow` is the weaker value, never a tightening, whatever
/// the platform rule says.
fn loosens(base: &Rule, t: &Tightening) -> bool {
    t.uninspectable == Some(Uninspectable::Allow)
        || t.scope == Some(DetectorScope::NewContent)
        || t.input_action.is_some_and(|a| a < base.input_action)
        || t.output_mode.is_some_and(|m| m < base.output_mode)
        || t.on_error.is_some_and(|o| o < base.on_error)
        || match (t.threshold, base.threshold) {
            (Some(_), None) => true,
            (Some(a), Some(b)) => a > b,
            (None, _) => false,
        }
}
