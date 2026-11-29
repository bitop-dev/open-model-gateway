//! Guardrail policy routes (#840; docs/guardrails-design.md §5, "Management
//! API sketch"): the workspace-type default, the platform per-workspace override
//! and the workspace local layer, plus the detector list.
//!
//! Who may do what:
//! - Platform Admins write type defaults and overrides; Platform Admins and
//!   Auditors read them (custom pattern text included).
//! - The owners and admins of a shared workspace, and the owner of a personal
//!   one, write its local layer and read its patterns.
//! - Members (and, on a shared workspace, platform staff) read the effective
//!   rules; custom patterns they may not read appear as a count.
//! - Platform staff never see a personal workspace's local layer: it is an
//!   owner-made choice. They see its platform layers.
//! - Inference keys are never management credentials, and admin tokens never
//!   write a local layer.
//!
//! Writes run in the management transaction (the shared catalog lock, then the
//! installation row), which serializes them. They take no authority lock:
//! admission never reads guardrails. The `guardrails` topic is bumped at commit
//! by the tables' triggers (0092).

use super::*;
use crate::guardrails::{
    patterns,
    policy::{self, Entry, Layer, LayerIn, Refusal, RuleSet, StoredRule},
};
use std::collections::{BTreeSet, HashMap, HashSet};

pub(super) const DETECTOR_UNAVAILABLE: &str = "This guardrail rule needs a detector, action, output mode or workload this gateway does not provide yet";
pub(super) const EGRESS_NOT_ALLOWED: &str =
    "The platform keeps guardrail inspection local; this detector sends text out of the gateway";
pub(super) const PATTERN_INVALID: &str =
    "A custom pattern does not compile within the guardrail pattern limits";
pub(super) const LOOSEN_NOT_ALLOWED: &str =
    "A workspace may tighten a platform guardrail rule, never weaken, replace or remove it";
pub(super) const REDACT_GENERATION_ONLY: &str =
    "A redact rule rewrites the text of generation requests only: name no other workload";
pub(super) const MODEL_UNAVAILABLE: &str = "detector.model must name an enabled model in the catalog that serves this detector's protocol (System One: systemone)";
pub(super) const MODEL_CATEGORIES: &str = "detector.categories names a category this detector has no question for: a model rule looks for moderation, prompt_injection or personal_data";
pub(super) const MODEL_RULE_LOCAL: &str = "detector.kind names a model detector, whose rules are the platform's: a workspace's own layer may tighten one, never add one";
pub(super) const MODEL_ACTION: &str = "input.action names an action this rule's detector does not take (a model rule monitors or blocks)";
pub(super) const RULE_UNWRITABLE: &str = "the layer holds a rule this API cannot write back (an LLM-judge rule, or a System One rule naming personal-data kinds), named by rule; a PUT replaces the whole layer and would drop it";
pub(super) const MODEL_OUTPUT: &str = "output.mode names an output mode this rule's detector does not run (a model rule reads input only: off)";
pub(super) const SCOPE_NOT_MODEL: &str =
    "scope is a model rule's: what its detector model reads (new_content or all)";
pub(super) const LAYER_CHANGED: &str =
    "This guardrail layer changed since it was read; read it again and retry";

/// A write must name the layer it was built from (`expected`: its id and
/// revision, or none). It is compared with the layer read in the write
/// transaction, which holds the installation row every guardrail write
/// takes first, so no other write can land between the check and the write.
fn unchanged(built_from: Option<bool>) -> std::result::Result<(), ApiError> {
    match built_from {
        Some(true) => Ok(()),
        Some(false) => Err(ApiError(StatusCode::CONFLICT, LAYER_CHANGED)),
        None => Err(ApiError(StatusCode::BAD_REQUEST, EXPECTED_REQUIRED)),
    }
}
pub(super) const EXPECTED_REQUIRED: &str = "Name the layer this write was built from: expected is its rule_set_id and revision, or null when there was none";

/// The reset's precondition: `rule_set_id` and `revision` of the override it
/// removes, both or neither (neither: no override).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ResetQuery {
    rule_set_id: Option<Uuid>,
    revision: Option<i64>,
}
impl ResetQuery {
    fn expected(&self) -> std::result::Result<Option<policy::Expected>, ApiError> {
        match (self.rule_set_id, self.revision) {
            (_, Some(revision)) if revision < 1 => Err(ApiError(
                StatusCode::BAD_REQUEST,
                "A revision is at least 1",
            )),
            (Some(rule_set_id), Some(revision)) => Ok(Some(policy::Expected {
                rule_set_id,
                revision,
            })),
            (None, None) => Ok(None),
            _ => Err(ApiError(
                StatusCode::BAD_REQUEST,
                "Name both rule_set_id and revision of the override, or neither when there is none",
            )),
        }
    }
}

/// A management error, or a refusal that names a rule.
pub(super) enum GuardrailError {
    Api(ApiError),
    Loosen(Uuid),
    /// A stored rule this API cannot write back, which the PUT would drop.
    Unwritable(Uuid),
}
impl<E: Into<ApiError>> From<E> for GuardrailError {
    fn from(e: E) -> Self {
        Self::Api(e.into())
    }
}
impl IntoResponse for GuardrailError {
    fn into_response(self) -> Response {
        match self {
            Self::Api(e) => e.into_response(),
            Self::Loosen(rule) => naming(StatusCode::FORBIDDEN, LOOSEN_NOT_ALLOWED, rule),
            Self::Unwritable(rule) => naming(StatusCode::BAD_REQUEST, RULE_UNWRITABLE, rule),
        }
    }
}
type Result<T> = std::result::Result<T, GuardrailError>;

/// The shared envelope (status, message, reason) plus the rule it names: its
/// id only, never its content.
fn naming(status: StatusCode, message: &'static str, rule: Uuid) -> Response {
    let mut body = json!({"error":{"code":status.as_str(),"message":message,"rule":rule}});
    if let Some((_, reason)) = super::errors::REASONS.iter().find(|(m, _)| *m == message) {
        body["error"]["reason"] = json!(reason);
    }
    (status, Json(body)).into_response()
}

fn refused(r: Refusal) -> GuardrailError {
    match r {
        Refusal::Invalid => GuardrailError::Api(invalid()),
        Refusal::DetectorUnavailable => {
            GuardrailError::Api(ApiError(StatusCode::BAD_REQUEST, DETECTOR_UNAVAILABLE))
        }
        Refusal::EgressNotAllowed => {
            GuardrailError::Api(ApiError(StatusCode::FORBIDDEN, EGRESS_NOT_ALLOWED))
        }
        Refusal::PatternInvalid => {
            GuardrailError::Api(ApiError(StatusCode::BAD_REQUEST, PATTERN_INVALID))
        }
        Refusal::RedactGenerationOnly => {
            GuardrailError::Api(ApiError(StatusCode::BAD_REQUEST, REDACT_GENERATION_ONLY))
        }
        Refusal::LoosenNotAllowed(rule) => GuardrailError::Loosen(rule),
        Refusal::Unwritable(rule) => GuardrailError::Unwritable(rule),
        Refusal::DetectorField(field) => {
            use policy::DetectorField as F;
            let message = match field {
                F::Model => MODEL_UNAVAILABLE,
                F::Categories => MODEL_CATEGORIES,
                F::Kind => MODEL_RULE_LOCAL,
                F::InputAction => MODEL_ACTION,
                F::OutputMode => MODEL_OUTPUT,
                F::Scope => SCOPE_NOT_MODEL,
            };
            GuardrailError::Api(ApiError(StatusCode::BAD_REQUEST, message))
        }
    }
}

/// The models a body's model rules name that a rule of each model detector
/// may name (in the catalog, serving the detector's protocol), and whether
/// each is enabled. Read in the write transaction, so a model disabled
/// meanwhile is not newly written.
async fn eligible_models(
    tx: &mut Transaction<'_, Postgres>,
    body: &LayerIn,
) -> Result<HashMap<(String, policy::DetectorKind), bool>> {
    let named: Vec<String> = body.models().into_iter().collect();
    if named.is_empty() {
        return Ok(HashMap::new());
    }
    let mut eligible = HashMap::new();
    for kind in policy::available::MODEL_WRITES {
        let Some(protocol) = kind.model_protocol() else {
            continue;
        };
        let names: Vec<(String, bool)> = sqlx::query_as("SELECT public_name,enabled FROM models WHERE public_name=ANY($1) AND $2=ANY(supported_protocols)")
            .bind(&named)
            .bind(protocol)
            .fetch_all(&mut **tx)
            .await?;
        eligible.extend(names.into_iter().map(|(n, on)| ((n, *kind), on)));
    }
    Ok(eligible)
}

pub(super) fn routes() -> Router<Store> {
    Router::new()
        .route("/api/v1/platform/guardrails/detectors", get(detectors))
        .route(
            "/api/v1/platform/workspace-types/{kind}/guardrails",
            get(type_guardrails).put(put_type_guardrails),
        )
        .route(
            "/api/v1/platform/workspaces/{ws}/guardrails",
            get(platform_workspace_guardrails)
                .put(put_platform_workspace_guardrails)
                .delete(reset_platform_workspace_guardrails),
        )
        .route(
            "/api/v1/workspaces/{ws}/guardrails",
            get(workspace_guardrails).put(put_workspace_guardrails),
        )
}

mod models;
mod store;
use store::{Platform, Scope, foreign_ids, load, platform, store};

use patterns::{LOCAL_COMPILES, PLATFORM_COMPILES};

/// Run `work` in one of `slots` (`patterns::in_slot`), as a management error.
async fn in_slot<T: Send + 'static>(
    slots: &'static tokio::sync::Semaphore,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T> {
    patterns::in_slot(slots, work).await.ok_or_else(|| {
        ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "Management storage unavailable",
        )
        .into()
    })
}

/// The body's custom patterns that compile within the limits. Compiling needs
/// no stored state, so it runs before the management transaction (never while
/// it holds the installation row), off the async workers and in a bounded
/// number of slots. The route policy layer has already refused a caller who
/// may not write this layer, before the body was read. Validation reaches at
/// most the first `MAX_PATTERNS` patterns in body order, so only those are
/// compiled, each distinct one once; any other pattern counts as not
/// compiling.
async fn compiled(body: &LayerIn, layer: Layer) -> Result<HashSet<String>> {
    let wanted: BTreeSet<String> = body.patterns(policy::MAX_PATTERNS).into_iter().collect();
    if wanted.is_empty() {
        return Ok(HashSet::new());
    }
    let slots = if layer == Layer::WorkspaceLocal {
        &LOCAL_COMPILES
    } else {
        &PLATFORM_COMPILES
    };
    in_slot(slots, move || {
        let limit = patterns::Limit::of(layer);
        wanted
            .into_iter()
            .filter(|p| patterns::valid_within(p, limit))
            .collect()
    })
    .await
}

/// Validate a PUT body against its layer.
async fn validated(
    tx: &mut Transaction<'_, Postgres>,
    body: LayerIn,
    compiled: &HashSet<String>,
    layer: Layer,
    platform: Option<&RuleSet>,
    current: Option<&RuleSet>,
) -> Result<(Option<bool>, Vec<StoredRule>)> {
    let wanted: Vec<Uuid> = body.ids();
    let foreign = foreign_ids(tx, current, &wanted).await?;
    let eligible = eligible_models(tx, &body).await?;
    policy::validate(
        body,
        &policy::WriteContext {
            layer,
            platform,
            current,
            foreign_ids: &foreign,
            compile: &|p| compiled.contains(p),
            model: &|name, kind| eligible.get(&(name.to_owned(), kind)).copied(),
        },
    )
    .map_err(refused)
}

/// Refuse renaming model `id` to `name` while a guardrail rule names it
/// (409 `model_named_by_guardrail`, naming the layers): a rule stores the
/// model's name, so a rename would leave it naming no model, and a model
/// given that name later would receive the text. Disabling stays allowed:
/// the rule then fails under its `on_error`, and `model_status` shows why.
/// Runs in the model write's transaction, under the exclusive catalog lock
/// that a guardrail write's model check waits for.
pub(super) async fn refuse_rename(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    name: &str,
) -> std::result::Result<(), ManagementError> {
    let layers: Vec<(String, Option<String>, Option<Uuid>)> = sqlx::query_as("SELECT DISTINCT s.layer,s.kind,s.workspace_id FROM guardrail_rules r JOIN guardrail_rule_sets s ON s.id=r.rule_set_id JOIN models m ON m.public_name=r.detector_ref WHERE m.id=$1 AND m.public_name<>$2 AND r.tightens_rule_id IS NULL AND r.detector_kind IN ('systemone','llm_judge') ORDER BY 1,2,3")
        .bind(id)
        .bind(name)
        .fetch_all(&mut **tx)
        .await?;
    if layers.is_empty() {
        return Ok(());
    }
    let named: Vec<String> = layers
        .into_iter()
        .map(|(layer, kind, ws)| match (layer.as_str(), kind, ws) {
            ("type_default", Some(k), _) => format!("the {k} workspace type's default"),
            ("workspace_override", _, Some(w)) => format!("the platform override of workspace {w}"),
            (_, _, Some(w)) => format!("workspace {w}'s own layer"),
            (l, ..) => l.to_owned(),
        })
        .collect();
    Err(ManagementError::detailed(
        StatusCode::CONFLICT,
        "model_named_by_guardrail",
        format!(
            "A guardrail rule names this model in {}: point those rules at another model before renaming it.",
            named.join(", ")
        ),
        json!({}),
    ))
}

// --- Audit -------------------------------------------------------------------

/// `guardrail_policy.updated`: the layer, its revision, and each entry's id,
/// what it refuses and what changes where its text goes and how it is
/// enforced (detector kind and model, scope, threshold, `on_error`,
/// `timeout_ms`); custom patterns only as a count.
async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    u: &impl Actor,
    ws: Option<Uuid>,
    scope: Scope<'_>,
    revision: Option<i64>,
    local_only: Option<bool>,
    rules: &[StoredRule],
) -> std::result::Result<(), ApiError> {
    let summary: Vec<Value> = rules
        .iter()
        .map(|r| match &r.entry {
            // What a rule refuses: its actions, what it does with content it
            // cannot read, and the workloads it covers (naming a never-read
            // one with Block switches that workload off).
            // Where its text goes and how it is enforced: the detector and its
            // model (a catalog name, configuration), what the model reads,
            // its threshold, `on_error` and timeout.
            Entry::Rule(rule) => json!({"id": r.id, "action": rule.input_action.as_str(), "output_mode": rule.output_mode.as_str(),
                "uninspectable": rule.uninspectable.as_str(), "workloads": rule.workloads.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
                "detector": rule.detector.kind.as_str(), "model": rule.detector.reference, "scope": rule.detector.scope.map(|s| s.as_str()),
                "threshold": rule.threshold.map(|t| f64::from(t) / 1000.0), "on_error": rule.on_error.as_str(), "timeout_ms": rule.timeout_ms}),
            Entry::Tightens(target, t) => json!({"id": r.id, "tightens": target, "action": t.input_action.map(|a| a.as_str()), "output_mode": t.output_mode.map(|m| m.as_str()),
                "uninspectable": t.uninspectable.map(|u| u.as_str()), "scope": t.scope.map(|s| s.as_str()),
                "threshold": t.threshold.map(|v| f64::from(v) / 1000.0), "on_error": t.on_error.map(|o| o.as_str())}),
        })
        .collect();
    let patterns: usize = rules
        .iter()
        .map(|r| match &r.entry {
            Entry::Rule(rule) => rule.detector.patterns.len(),
            Entry::Tightens(..) => 0,
        })
        .sum();
    let mut metadata = json!({
        "layer": scope.layer().as_str(),
        "revision": revision,
        "rules": summary,
        "custom_patterns": patterns,
        "count": rules.len(),
        "reset": revision.is_none(),
    });
    if let Some(l) = local_only {
        metadata["local_only"] = json!(l);
    }
    if let Scope::Type(k) = scope {
        metadata["kind"] = json!(k);
    }
    let (kind, id) = match scope {
        Scope::Type(_) => ("workspace_type", None),
        Scope::Override(w) | Scope::Local(w) => ("workspace", Some(w)),
    };
    resources::audit(tx, u, ws, "guardrail_policy.updated", kind, id, metadata).await
}

/// `guardrail_policy.updated` audit metadata, key by key: each entry's id, the
/// platform rule a tightening entry names, its closed codes (action, output
/// mode, uninspectable, workloads, detector, scope, `on_error`), its detector
/// model's catalog name, threshold and timeout; the layer, revision and
/// flags; a pattern count. Never a rule's name or a custom pattern.
pub(super) fn audit_field(action: &str, k: &str, v: &Value) -> bool {
    if action != "guardrail_policy.updated" {
        return false;
    }
    match k {
        "layer" => v.as_str().is_some_and(|s| {
            matches!(s, "type_default" | "workspace_override" | "workspace_local")
        }),
        "revision" => v.is_null() || v.is_u64(),
        "custom_patterns" => v.is_u64(),
        "local_only" | "reset" => v.is_boolean(),
        "rules" => v.as_array().is_some_and(|rules| {
            rules.len() <= crate::guardrails::policy::MAX_RULES
                && rules.iter().all(|r| r.as_object().is_some_and(audit_rule))
        }),
        _ => false,
    }
}

/// One entry of `guardrail_policy.updated`'s `rules` ([`audit_field`]).
fn audit_rule(o: &serde_json::Map<String, Value>) -> bool {
    use crate::guardrails::policy::{DetectorKind, DetectorScope, OnError, Workload};
    let closed = |k: &str, parse: fn(&str) -> bool| {
        o.get(k)
            .is_none_or(|v| v.is_null() || v.as_str().is_some_and(parse))
    };
    let id = |k: &str| {
        o.get(k)
            .and_then(Value::as_str)
            .is_some_and(|id| Uuid::parse_str(id).is_ok())
    };
    o.keys().all(|k| {
        matches!(
            k.as_str(),
            "id" | "tightens"
                | "action"
                | "output_mode"
                | "uninspectable"
                | "workloads"
                | "detector"
                | "model"
                | "scope"
                | "threshold"
                | "on_error"
                | "timeout_ms"
        )
    }) && id("id")
        && (o.get("tightens").is_none() || id("tightens"))
        && closed("action", |s| {
            matches!(s, "off" | "monitor" | "redact" | "block")
        })
        && closed("output_mode", |s| {
            matches!(s, "off" | "monitor" | "stop" | "block")
        })
        && closed("uninspectable", |s| matches!(s, "allow" | "deny"))
        && closed("detector", |s| DetectorKind::parse(s).is_some())
        && closed("scope", |s| DetectorScope::parse(s).is_some())
        && closed("on_error", |s| OnError::parse(s).is_some())
        && closed("model", crate::guardrails::write::valid_model_name)
        && o.get("threshold")
            .is_none_or(|v| v.is_null() || v.as_f64().is_some_and(|t| (0.0..=1.0).contains(&t)))
        && o.get("timeout_ms")
            .is_none_or(|v| v.is_null() || v.is_u64())
        && o.get("workloads").is_none_or(|w| {
            w.as_array().is_some_and(|w| {
                w.len() <= 8
                    && w.iter()
                        .all(|w| w.as_str().is_some_and(|w| Workload::parse(w).is_some()))
            })
        })
}

// --- Responses ---------------------------------------------------------------

fn set_json(set: Option<&RuleSet>, show_patterns: bool) -> Value {
    set.map_or(Value::Null, |s| {
        json!({
            "id": s.id,
            "layer": s.layer.as_str(),
            "revision": s.revision,
            "local_only": s.local_only,
            "rules": s.rules.iter().map(|r| policy::rule_json(r.id, &r.entry, show_patterns)).collect::<Vec<_>>(),
        })
    })
}

/// The workspace view: its platform layer, its local layer and the effective
/// rules. `local_visible` is false only for platform staff on a personal
/// workspace (owner-made choice); the effective list is then omitted.
fn workspace_json(
    ws: Uuid,
    p: &Platform,
    local: Option<&RuleSet>,
    local_visible: bool,
    platform_patterns: bool,
    local_patterns: bool,
) -> Value {
    let current = p.current();
    let effective = local_visible.then(|| {
        policy::effective_json(&policy::compose(current, local), |layer| {
            if layer == Layer::WorkspaceLocal {
                local_patterns
            } else {
                platform_patterns
            }
        })
    });
    json!({
        "workspace_id": ws,
        "kind": p.kind,
        "platform": {
            "source": if p.workspace_override.is_some() { "workspace_override" } else { "type_default" },
            "rule_set": set_json(current, platform_patterns),
        },
        "egress": {"local_only": current.and_then(|s| s.local_only).unwrap_or(false)},
        "local": if local_visible { set_json(local, local_patterns) } else { Value::Null },
        "local_visible": local_visible,
        "effective": effective,
        // The engine enforces input rules, for these workloads only.
        "enforced": true,
        "inspected_workloads": crate::guardrails::enforce::INSPECTED_WORKLOADS,
    })
}

fn kind(k: &str) -> std::result::Result<(), ApiError> {
    if matches!(k, "personal" | "team" | "project") {
        Ok(())
    } else {
        Err(invalid())
    }
}

async fn platform_tx<'a>(
    s: &'a Store,
    u: &impl Actor,
    write: bool,
) -> std::result::Result<Transaction<'a, Postgres>, ApiError> {
    let mut tx = resources::installation_tx(s).await?;
    if write {
        resources::platform_write(&mut tx, u).await?;
    } else {
        resources::platform_read(&mut tx, u).await?;
    }
    Ok(tx)
}

// --- Handlers ------------------------------------------------------------------

async fn detectors(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
) -> Result<Json<Value>> {
    let tx = platform_tx(&s, &u, false).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"detectors": policy::detectors_json(), "inspected_workloads": crate::guardrails::enforce::INSPECTED_WORKLOADS}),
    ))
}

async fn type_guardrails(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
    Path(k): Path<String>,
) -> Result<Json<Value>> {
    kind(&k)?;
    let mut tx = platform_tx(&s, &u, false).await?;
    let set = load(&mut tx, Scope::Type(&k)).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"kind": k, "rule_set": set_json(set.as_ref(), true), "inspected_workloads": crate::guardrails::enforce::INSPECTED_WORKLOADS}),
    ))
}

async fn put_type_guardrails(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
    Path(k): Path<String>,
    Json(body): Json<LayerIn>,
) -> Result<Json<Value>> {
    kind(&k)?;
    let compiled = compiled(&body, Layer::TypeDefault).await?;
    let mut tx = platform_tx(&s, &u, true).await?;
    let scope = Scope::Type(&k);
    let current = load(&mut tx, scope).await?;
    unchanged(body.built_from(current.as_ref()))?;
    let (local_only, rules) = validated(
        &mut tx,
        body,
        &compiled,
        Layer::TypeDefault,
        None,
        current.as_ref(),
    )
    .await?;
    let (_, revision) = store(
        &mut tx,
        scope,
        current.as_ref(),
        local_only,
        &rules,
        u.user_id(),
    )
    .await?;
    audit(&mut tx, &u, None, scope, Some(revision), local_only, &rules).await?;
    let set = load(&mut tx, scope).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"kind": k, "rule_set": set_json(set.as_ref(), true), "inspected_workloads": crate::guardrails::enforce::INSPECTED_WORKLOADS}),
    ))
}

/// This month's decisions on a workspace per action and category, read
/// after the management transaction committed (a month-wide aggregate never
/// runs while the installation row is held). Totals only, never request
/// detail, so also for a personal workspace; never of what its owner chose:
/// its local layer's rules, or a platform rule its owner tightened, and
/// never per personal-data kind (`kind` is null).
/// `findings` sums the distinct matches of decisions that found something.
async fn with_totals(s: &Store, ws: Uuid, mut v: Value) -> Result<Value> {
    let owner_visible = v["kind"] != "personal";
    // A bound parameter, so only this month's partition is read (a volatile
    // expression in the predicate prunes nothing).
    let today = gateway_datetime_compat::UtcInstant::now().date();
    let month = gateway_datetime_compat::CalendarDate::new(today.year(), today.month(), 1)
        .and_then(|d| d.midnight())
        .map_err(|_| {
            ApiError(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "Management storage unavailable",
            )
        })?;
    // Per action, category and (for personal data) kind; a personal
    // workspace's per action and category only, without kind: platform
    // staff see its totals, not which kinds of personal data its owner sent,
    // nor how many (a rule's decision on one request counts once, however
    // many kinds it found).
    // Not readable (`skipped`) totals are split by their rule's own verdict
    // (`refuses`): decisions of rules that refuse what they cannot read are
    // never added to those of rules that let it through, whatever other
    // decisions did to the request (so nothing about an owner's own rules
    // shows through a platform rule's row). Other actions are not split
    // (`refuses` is null), so one decision of a rule counts once. Rows
    // written before migration 0100 have no verdict (null).
    // Decisions on input and on delivered output (#842) are totalled apart
    // (`stage`); an output `skipped` (past the cap, busy, a native batch's
    // results) has no verdict.
    // stage, action, category, kind, refuses, decisions, findings
    type Total = (
        String,
        String,
        String,
        Option<String>,
        Option<bool>,
        i64,
        i64,
    );
    let totals: Vec<Total> = sqlx::query_as(
        "SELECT stage,action,category,CASE WHEN $2 THEN kind END AS k,CASE WHEN action='skipped' AND stage='input' THEN refuses END AS r,CASE WHEN $2 THEN count(*) ELSE count(DISTINCT (root_request_id,rule_id,stage)) END,coalesce(sum(count) FILTER(WHERE action IN('monitored','redacted','blocked','stopped')),0)::bigint FROM guardrail_events WHERE workspace_id=$1 AND created_at>=$3 AND ($2 OR (layer<>'workspace_local' AND NOT tightened)) GROUP BY stage,action,category,k,r ORDER BY stage,action,category,k NULLS FIRST,r NULLS FIRST",
    )
    .bind(ws)
    .bind(owner_visible)
    .bind(month)
    .fetch_all(&s.pool)
    .await?;
    v["decisions_this_month"] = totals
        .into_iter()
        .map(|(stage, action, category, kind, refuses, decisions, findings)| {
            json!({"stage":stage,"action":action,"category":category,"kind":kind,"refuses":refuses,"decisions":decisions,"findings":findings})
        })
        .collect();
    Ok(v)
}

async fn platform_view(tx: &mut Transaction<'_, Postgres>, ws: Uuid) -> Result<Value> {
    let p = platform(tx, ws).await?;
    // A personal workspace's local layer is the owner's own choice.
    let local_visible = p.kind != "personal";
    let local = if local_visible {
        load(tx, Scope::Local(ws)).await?
    } else {
        None
    };
    let mut v = workspace_json(ws, &p, local.as_ref(), local_visible, true, true);
    models::mark(tx, ws, &mut v).await?;
    v["type_default"] = set_json(p.type_default.as_ref(), true);
    v["override"] = set_json(p.workspace_override.as_ref(), true);
    Ok(v)
}

async fn platform_workspace_guardrails(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
    Path(ws): Path<Uuid>,
) -> Result<Json<Value>> {
    let mut tx = platform_tx(&s, &u, false).await?;
    let v = platform_view(&mut tx, ws).await?;
    tx.commit().await?;
    Ok(Json(with_totals(&s, ws, v).await?))
}

async fn put_platform_workspace_guardrails(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
    Path(ws): Path<Uuid>,
    Json(body): Json<LayerIn>,
) -> Result<Json<Value>> {
    let compiled = compiled(&body, Layer::WorkspaceOverride).await?;
    let mut tx = platform_tx(&s, &u, true).await?;
    platform(&mut tx, ws).await?;
    let scope = Scope::Override(ws);
    let current = load(&mut tx, scope).await?;
    unchanged(body.built_from(current.as_ref()))?;
    let (local_only, rules) = validated(
        &mut tx,
        body,
        &compiled,
        Layer::WorkspaceOverride,
        None,
        current.as_ref(),
    )
    .await?;
    let (_, revision) = store(
        &mut tx,
        scope,
        current.as_ref(),
        local_only,
        &rules,
        u.user_id(),
    )
    .await?;
    audit(
        &mut tx,
        &u,
        Some(ws),
        scope,
        Some(revision),
        local_only,
        &rules,
    )
    .await?;
    let v = platform_view(&mut tx, ws).await?;
    tx.commit().await?;
    Ok(Json(with_totals(&s, ws, v).await?))
}

async fn reset_platform_workspace_guardrails(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
    Path(ws): Path<Uuid>,
    Query(q): Query<ResetQuery>,
) -> Result<Json<Value>> {
    let mut tx = platform_tx(&s, &u, true).await?;
    platform(&mut tx, ws).await?;
    let expected = q.expected()?;
    let current = load(&mut tx, Scope::Override(ws)).await?;
    unchanged(Some(policy::Expected::matches(expected, current.as_ref())))?;
    if let Some(set) = current {
        // The removal is made by the Platform Admin who moves the revision:
        // the database removes an override's rules and the override only in
        // that transaction (0092).
        sqlx::query("UPDATE guardrail_rule_sets SET revision=revision+1,updated_by=$2 WHERE id=$1")
            .bind(set.id)
            .bind(u.user_id())
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM guardrail_rules WHERE rule_set_id=$1")
            .bind(set.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM guardrail_rule_sets WHERE id=$1")
            .bind(set.id)
            .execute(&mut *tx)
            .await?;
        audit(&mut tx, &u, Some(ws), Scope::Override(ws), None, None, &[]).await?;
    }
    let v = platform_view(&mut tx, ws).await?;
    tx.commit().await?;
    Ok(Json(with_totals(&s, ws, v).await?))
}

async fn workspace_view(
    tx: &mut Transaction<'_, Postgres>,
    ws: Uuid,
    a: &resources::WorkspaceAccess,
) -> Result<Value> {
    let p = platform(tx, ws).await?;
    let local = load(tx, Scope::Local(ws)).await?;
    // Pattern text for those who may read that layer's configuration: the
    // layer's writers, and platform staff for the platform layer (and for a
    // shared workspace's local layer). Everyone else sees a count.
    let shared = a.kind != "personal";
    let mut v = workspace_json(
        ws,
        &p,
        local.as_ref(),
        true,
        a.platform_reader,
        a.admin || (a.platform_reader && shared),
    );
    models::mark(tx, ws, &mut v).await?;
    Ok(v)
}

async fn workspace_guardrails(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
    Path(ws): Path<Uuid>,
) -> Result<Json<Value>> {
    let (mut tx, a) = resources::workspace_tx(&s, &u, ws).await?;
    a.metadata_read()?;
    let mut v = workspace_view(&mut tx, ws, &a).await?;
    v["can_edit"] = json!(a.admin);
    tx.commit().await?;
    Ok(Json(v))
}

async fn put_workspace_guardrails(
    State(s): State<Store>,
    Extension(u): Extension<BrowserPrincipal>,
    Path(ws): Path<Uuid>,
    Json(body): Json<LayerIn>,
) -> Result<Json<Value>> {
    let compiled = compiled(&body, Layer::WorkspaceLocal).await?;
    let (mut tx, a) = resources::workspace_tx(&s, &u, ws).await?;
    // Owners and admins of a shared workspace; the owner of a personal one.
    if !a.admin {
        return Err(denied().into());
    }
    let p = platform(&mut tx, ws).await?;
    let scope = Scope::Local(ws);
    let current = load(&mut tx, scope).await?;
    unchanged(body.built_from(current.as_ref()))?;
    let (_, rules) = validated(
        &mut tx,
        body,
        &compiled,
        Layer::WorkspaceLocal,
        p.current(),
        current.as_ref(),
    )
    .await?;
    let (_, revision) = store(&mut tx, scope, current.as_ref(), None, &rules, u.user_id()).await?;
    audit(&mut tx, &u, Some(ws), scope, Some(revision), None, &rules).await?;
    let mut v = workspace_view(&mut tx, ws, &a).await?;
    v["can_edit"] = json!(true);
    tx.commit().await?;
    Ok(Json(v))
}

#[cfg(test)]
mod slot_tests {
    use super::*;

    static SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

    #[tokio::test]
    async fn a_dropped_request_keeps_its_slot_until_the_work_ends() {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let (started, running) = tokio::sync::oneshot::channel::<()>();
        let request = tokio::spawn(in_slot(&SLOT, move || {
            started.send(()).unwrap();
            wait.recv().unwrap();
        }));
        running.await.unwrap();
        // The client goes away while the work runs: the slot stays taken.
        request.abort();
        assert!(request.await.is_err_and(|e| e.is_cancelled()));
        assert_eq!(SLOT.available_permits(), 0);
        release.send(()).unwrap();
        // Freed once the blocking work itself has ended.
        let _again = tokio::time::timeout(std::time::Duration::from_secs(5), SLOT.acquire())
            .await
            .expect("the slot is freed when the work ends")
            .unwrap();
    }
}
