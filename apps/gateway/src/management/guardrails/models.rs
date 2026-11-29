//! The detector models of a workspace's effective model rules (#843): whether
//! the workspace can use each now, and which providers serve it (the egress
//! sentence names them). A write checks only the catalog (the model exists,
//! is enabled and serves the detector's protocol); what a workspace may use
//! changes without a guardrail write, so the view marks a rule whose model
//! the workspace cannot use, and the rule then fails under its `on_error`.
use super::*;

/// A catalog model: its name, whether it is enabled, its protocols, whether
/// the workspace may use it, and the providers of its enabled routes.
type ModelRow = (String, bool, Vec<String>, bool, Vec<String>);

/// Mark each effective model rule of `view` (a workspace's guardrails view)
/// with `detector.model_status`: `usable`, the `reason` it is not (`missing`,
/// `disabled`, `unsupported`: not serving the detector's protocol,
/// `not_available`: not available to the workspace, `no_route`: no enabled
/// route), and the `providers` of its enabled routes.
pub(super) async fn mark(
    tx: &mut Transaction<'_, Postgres>,
    ws: Uuid,
    view: &mut Value,
) -> std::result::Result<(), sqlx::Error> {
    let Some(effective) = view["effective"].as_array_mut() else {
        return Ok(());
    };
    let named: Vec<String> = effective
        .iter()
        .filter_map(|r| Some(r["detector"]["model"].as_str()?.to_owned()))
        .collect();
    if named.is_empty() {
        return Ok(());
    }
    let rows: Vec<ModelRow> = sqlx::query_as("SELECT m.public_name,m.enabled,m.supported_protocols,workspace_model_allowed($1,m.id),coalesce((SELECT array_agg(DISTINCT p.provider ORDER BY p.provider) FROM deployments d JOIN provider_connections p ON p.id=d.provider_connection_id WHERE d.model_id=m.id AND d.enabled AND p.enabled),'{}') FROM models m WHERE m.public_name=ANY($2)")
        .bind(ws)
        .bind(&named)
        .fetch_all(&mut **tx)
        .await?;
    for rule in effective.iter_mut() {
        let Some(name) = rule["detector"]["model"].as_str().map(str::to_owned) else {
            continue;
        };
        let protocol = rule["detector"]["kind"]
            .as_str()
            .and_then(policy::DetectorKind::parse)
            .and_then(policy::DetectorKind::model_protocol)
            .unwrap_or("systemone");
        let found = rows.iter().find(|r| r.0 == name);
        let reason = match found {
            None => Some("missing"),
            Some((_, false, ..)) => Some("disabled"),
            Some((_, _, protocols, ..)) if !protocols.iter().any(|p| p == protocol) => {
                Some("unsupported")
            }
            Some((_, _, _, false, _)) => Some("not_available"),
            // No enabled route: the detector call finds no candidate.
            Some((.., providers)) if providers.is_empty() => Some("no_route"),
            Some(_) => None,
        };
        let providers = found.map_or_else(Vec::new, |r| r.4.clone());
        rule["detector"]["model_status"] =
            json!({"usable": reason.is_none(), "reason": reason, "providers": providers});
    }
    Ok(())
}

/// Refuse renaming model `id` to `name` while a guardrail rule names it
/// (409 `model_named_by_guardrail`, naming the layers): a rule stores the
/// model's name, so a rename would leave it naming no model, and a model
/// given that name later would receive the text. Disabling stays allowed:
/// the rule then fails under its `on_error`, and `model_status` shows why.
/// Runs in the model write's transaction, under the exclusive catalog lock
/// that a guardrail write's model check waits for.
pub(in crate::management) async fn refuse_rename(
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
