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
pub(super) const PATTERN_UNBOUNDED: &str = "A stop rule's custom pattern can match more than its window reads at once (the output holdback, GATEWAY_GUARDRAIL_OUTPUT_HOLDBACK_BYTES, less 33 bytes of context, and at most 1,024 bytes): bound its repetitions, or use block";
pub(super) const LOOSEN_NOT_ALLOWED: &str =
    "A workspace may tighten a platform guardrail rule, never weaken, replace or remove it";
pub(super) const REDACT_GENERATION_ONLY: &str =
    "A redact rule rewrites the text of generation requests only: name no other workload";
pub(super) const MODEL_UNAVAILABLE: &str = "detector.model must name an enabled model in the catalog that serves this detector's protocol (System One: systemone; LLM judge: chat_completions)";
pub(super) const MODEL_CATEGORIES: &str = "detector.categories names a category this detector has no question for: a model rule looks for moderation, prompt_injection or personal_data (an LLM-judge rule also for custom alone, by its own detector.rubric)";
pub(super) const MODEL_RULE_LOCAL: &str = "detector.kind names a model detector, whose rules are the platform's: a workspace's own layer may tighten one, never add one";
pub(super) const MODEL_ACTION: &str = "input.action names an action this rule's detector does not take (a model rule monitors or blocks)";
pub(super) const RULE_UNWRITABLE: &str = "the layer holds a rule this API cannot write back (a model rule naming personal-data kinds, or one this release cannot run), named by rule; a PUT replaces the whole layer and would drop it";
pub(super) const MODEL_OUTPUT: &str = "output.mode names an output mode this rule's detector does not run (a model rule: off, monitor or block; never stop)";
pub(super) const RUBRIC_INVALID: &str = "detector.rubric is an LLM-judge rule's own rubric, for category custom alone: one line of 1 to 2,000 characters, not only whitespace, with no control, line or paragraph separator or invisible format character";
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
        Refusal::PatternUnbounded => {
            GuardrailError::Api(ApiError(StatusCode::BAD_REQUEST, PATTERN_UNBOUNDED))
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
                F::Rubric => RUBRIC_INVALID,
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

mod audit;
mod models;
mod store;
use audit::audit;
pub(super) use audit::audit_field;
pub(super) use models::refuse_rename;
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
