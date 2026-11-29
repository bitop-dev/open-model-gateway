//! A model rule's write (#843): its detector model, scope and threshold, the
//! categories and settings this release runs, the model check against the
//! catalog, and the stored rules a PUT may not drop.
use super::*;

/// A model rule's detector model, its scope and its threshold.
pub(super) type ModelFields = (Option<String>, Option<DetectorScope>, Option<Threshold>);

/// A model rule's detector model, scope and threshold (#843): the model is
/// 1 to 200 characters (`validate` requires one, after the egress check, and
/// checks it against the catalog), every category is one the detector asks
/// about, the scope defaults to `new_content` and the threshold to the
/// detector's (stored, so a workspace can tighten it). A pattern rule names
/// none of them.
pub(super) fn model_fields(
    kind: DetectorKind,
    model: Option<String>,
    scope: Option<String>,
    threshold: Option<Threshold>,
) -> Result<ModelFields, Refusal> {
    let field = |f| Err(Refusal::DetectorField(f));
    if !kind.model() {
        return match (model, scope) {
            (None, None) => Ok((None, None, threshold)),
            (Some(_), _) => field(DetectorField::Model),
            (None, Some(_)) => field(DetectorField::Scope),
        };
    }
    if model.as_deref().is_some_and(|m| !valid_model_name(m)) {
        return field(DetectorField::Model);
    }
    let default = crate::guardrails::systemone::DEFAULT_THRESHOLD;
    let scope = scope
        .as_deref()
        .map_or(Ok(DetectorScope::NewContent), |v| {
            name_of(DetectorScope::parse, v)
        })?;
    Ok((model, Some(scope), Some(threshold.unwrap_or(default))))
}

/// A detector model's name as a write may give it: 1 to 200 characters,
/// none of them a control character (a NUL cannot be stored at all).
pub fn valid_model_name(m: &str) -> bool {
    (1..=200).contains(&m.chars().count()) && !m.chars().any(char::is_control)
}

/// The categories a model detector asks about.
pub(super) fn model_categories(kind: DetectorKind) -> &'static [Category] {
    match kind {
        DetectorKind::Systemone => available::systemone::CATEGORIES,
        _ => available::judge::CATEGORIES,
    }
}

/// A stored model rule's output modes. A model judges the whole output
/// once, after it is generated (the output check), so there is no point in a
/// stream at which to `stop` it: `stop` is not runnable for one.
const MODEL_OUTPUT_MODES: &[OutputMode] =
    &[OutputMode::Off, OutputMode::Monitor, OutputMode::Block];

/// Whether this release runs a stored System One rule: one naming its
/// detector model, looking only for the categories its fixed questions
/// cover, monitoring or blocking input. A platform layer's write checks the
/// same before storing one (`validate`).
pub(super) fn systemone_runnable(r: &Rule) -> Result<(), Refusal> {
    use crate::guardrails::policy::available::systemone;
    if r.detector.reference.is_none()
        || r.detector.categories.is_empty()
        || !r.detector.patterns.is_empty()
        || !r.detector.kinds.is_empty()
    {
        return Err(Refusal::DetectorUnavailable);
    }
    needs(systemone::PROTECTIONS, &r.protection)?;
    for c in &r.detector.categories {
        needs(systemone::CATEGORIES, c)?;
    }
    // The protection is one of the categories the rule asks about.
    if !systemone::category(r.protection).is_some_and(|c| r.detector.categories.contains(&c)) {
        return Err(Refusal::DetectorUnavailable);
    }
    needs(systemone::INPUT_ACTIONS, &r.input_action)?;
    needs(MODEL_OUTPUT_MODES, &r.output_mode)?;
    for w in &r.workloads {
        needs(available::WORKLOADS, w)?;
    }
    needs(available::UNINSPECTABLE, &r.uninspectable)
}

/// Whether this release runs a stored LLM-judge rule: one naming its
/// detector model, monitoring or blocking input, and either looking only for
/// the categories its built-in rubrics cover, or only for `custom` by a
/// rubric of its own (0105). A platform layer's write checks the same before
/// storing one (`validate`).
pub(super) fn judge_runnable(r: &Rule) -> Result<(), Refusal> {
    use crate::guardrails::policy::{Category, Protection, available::judge};
    if r.detector.reference.is_none()
        || r.detector.categories.is_empty()
        || !r.detector.patterns.is_empty()
        || !r.detector.kinds.is_empty()
    {
        return Err(Refusal::DetectorUnavailable);
    }
    match &r.detector.rubric {
        // Its own rubric: `custom` alone, the rubric one a rule may hold.
        Some(rubric) => {
            let custom_only = r.protection == Protection::Custom
                && r.detector.categories.len() == 1
                && r.detector.categories.contains(&Category::Custom);
            if !custom_only || !crate::guardrails::judge::valid_rubric(rubric) {
                return Err(Refusal::DetectorUnavailable);
            }
        }
        None => {
            needs(judge::PROTECTIONS, &r.protection)?;
            for c in &r.detector.categories {
                needs(judge::CATEGORIES, c)?;
            }
            // The protection is one of the categories the rule asks about.
            if !judge::category(r.protection).is_some_and(|c| r.detector.categories.contains(&c)) {
                return Err(Refusal::DetectorUnavailable);
            }
        }
    }
    needs(judge::INPUT_ACTIONS, &r.input_action)?;
    needs(MODEL_OUTPUT_MODES, &r.output_mode)?;
    for w in &r.workloads {
        needs(available::WORKLOADS, w)?;
    }
    needs(available::UNINSPECTABLE, &r.uninspectable)
}

/// A PUT replaces the whole layer: one that would drop a stored rule this
/// API cannot write back (a model rule naming personal-data kinds, or one
/// this release cannot run) is refused, naming the rule, so no write erases
/// it silently.
pub(super) fn keeps_unwritable(cx: &WriteContext<'_>, kept: &HashSet<Uuid>) -> Result<(), Refusal> {
    let Some(current) = cx.current else {
        return Ok(());
    };
    for stored in &current.rules {
        if let Entry::Rule(r) = &stored.entry
            && !kept.contains(&stored.id)
            && !writable(r)
        {
            return Err(Refusal::Unwritable(stored.id));
        }
    }
    Ok(())
}

/// Whether a PUT could write a stored rule back as it is.
pub(super) fn writable(r: &Rule) -> bool {
    !r.detector.kind.model()
        || (available::MODEL_WRITES.contains(&r.detector.kind)
            && r.detector.kinds.is_empty()
            && (r.detector.rubric.is_none() || r.detector.kind == DetectorKind::LlmJudge)
            && available::MODEL_WRITE_OUTPUT_MODES.contains(&r.output_mode)
            && runnable(r).is_ok())
}

/// Before the pattern checks: `custom` and `secret` are pattern categories
/// a model detector has no question for (#843), except a judge rule's
/// `custom` by a rubric of its own (`own_rubric`, #844).
pub(super) fn categories_fit(
    kind: DetectorKind,
    own_rubric: bool,
    categories: &BTreeSet<Category>,
) -> Result<(), Refusal> {
    if kind.model()
        && !own_rubric
        && !categories
            .iter()
            .all(|c| model_categories(kind).contains(c))
    {
        return Err(Refusal::DetectorField(DetectorField::Categories));
    }
    Ok(())
}

/// A rule's own rubric as written (#844, 0105): an LLM-judge rule's, for
/// `custom` alone, one line of 1 to 2,000 characters
/// (`judge::valid_rubric`, the same rule as the database's CHECK). Written
/// by Platform Admins only: a model rule belongs to a platform layer
/// (`model_rule_fits`, and 0106's trigger), whose writers are the
/// platform's.
pub(super) fn rubric_of(
    kind: DetectorKind,
    rubric: Option<String>,
    categories: &BTreeSet<Category>,
) -> Result<Option<String>, Refusal> {
    let Some(rubric) = rubric else {
        return Ok(None);
    };
    let custom_only = categories.len() == 1 && categories.contains(&Category::Custom);
    if kind != DetectorKind::LlmJudge
        || !custom_only
        || !crate::guardrails::judge::valid_rubric(&rubric)
    {
        return Err(Refusal::DetectorField(DetectorField::Rubric));
    }
    Ok(Some(rubric))
}

/// Whether a model rule may be written here: a model rule is the platform's
/// (a workspace's own layer may tighten one, never add one: the 0106 trigger
/// holds the same), of a detector this release writes, naming a model the
/// catalog serves it with.
pub(super) fn model_rule_fits(
    rule: &Rule,
    id: Uuid,
    platform_layer: bool,
    cx: &WriteContext<'_>,
) -> Result<(), Refusal> {
    if !platform_layer {
        return Err(Refusal::DetectorField(DetectorField::Kind));
    }
    needs(available::MODEL_WRITES, &rule.detector.kind)?;
    // A model rule never runs `stop` (`MODEL_OUTPUT_MODES`): a rule this
    // release cannot run. It runs `monitor` and `block` when stored, but the
    // API writes one with output `off` only, until it takes those modes.
    needs(MODEL_OUTPUT_MODES, &rule.output_mode)?;
    if !available::MODEL_WRITE_OUTPUT_MODES.contains(&rule.output_mode) {
        return Err(Refusal::DetectorField(DetectorField::OutputMode));
    }
    let named = rule.detector.reference.as_deref();
    match named.and_then(|m| (cx.model)(m, rule.detector.kind)) {
        Some(true) => Ok(()),
        // A disabled model that the stored rule already names: the layer
        // stays editable while its detector is down (to set the rule
        // `fail_open`, say); the rule fails under its `on_error` meanwhile.
        Some(false) if names_already(cx, id, rule) => Ok(()),
        _ => Err(Refusal::DetectorField(DetectorField::Model)),
    }
}

/// Whether the layer's stored rule `id` names `rule`'s detector and model.
pub(super) fn names_already(cx: &WriteContext<'_>, id: Uuid, rule: &Rule) -> bool {
    cx.current.is_some_and(|c| {
        c.rules.iter().any(|s| {
            s.id == id
                && matches!(&s.entry, Entry::Rule(r) if r.detector.kind == rule.detector.kind
                    && r.detector.reference == rule.detector.reference)
        })
    })
}
