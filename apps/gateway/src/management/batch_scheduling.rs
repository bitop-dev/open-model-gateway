//! Admin › model › route › Batch scheduling (0022; docs/batches.md#scheduling-on-self-hosted-models).
//!
//! - `GET /api/v1/platform/deployments/{deployment}/batch-scheduling`
//!   (platform readers): the route's settings (defaults when unset), whether
//!   it accepts a priority hint, and its batch queue: lines waiting and
//!   running, the pause reason and the last server metrics reading.
//! - `PUT …` (platform writers): replace the settings. A metrics URL must be
//!   `/metrics` on an approved local endpoint's origin
//!   (`GATEWAY_LOCAL_UPSTREAMS`); priority hints need a vLLM-compatible route.
//!   The metrics credential (`metrics.auth`) is a bearer token or basic
//!   password reference on the provider allowlist: set or replaced by naming
//!   it, removed with `{"kind":"none"}` or `null`, kept when absent (only
//!   while the URL is unchanged). A reference is never returned or audited.
//!   Audited as `batch_scheduling.updated`.
use super::*;

#[test]
fn management_openapi_slice3_scheduling_request_vectors() {
    openapi::requests::vectors::<crate::jobs::schedule::RouteSettings>(
        "PUT",
        "/api/v1/platform/deployments/{deployment}/batch-scheduling",
        json!({"max_concurrency":2,"yield_live_threshold":1,"metrics":{"url":"http://127.0.0.1:9999/metrics","max_waiting":0,"max_running":1,"max_kv_cache_percent":10,"auth":{"kind":"bearer","token_ref":"env:METRICS_TOKEN"}},"priority":1,"window":{"timezone":"UTC","days":["mon"],"start":"23:00","end":"06:00"}}),
    );
    openapi::requests::component_vectors::<crate::jobs::schedule::MetricsGate>(
        "PUT",
        "/api/v1/platform/deployments/{deployment}/batch-scheduling",
        "SetupMetricsGate",
        json!({"url":"http://127.0.0.1:9999/metrics","max_waiting":0,"max_running":1,"max_kv_cache_percent":10,"auth":{"kind":"basic","username":"scraper","password_ref":"env:METRICS_PASSWORD"}}),
    );
    openapi::requests::component_vectors::<crate::jobs::schedule::MetricsAuth>(
        "PUT",
        "/api/v1/platform/deployments/{deployment}/batch-scheduling",
        "SetupMetricsAuth",
        json!({"kind":"bearer","token_ref":"env:METRICS_TOKEN"}),
    );
}

use crate::jobs::schedule::{self, RouteSettings};

pub(super) fn routes() -> Router<Store> {
    Router::new().route(
        "/api/v1/platform/deployments/{deployment}/batch-scheduling",
        get(read).put(write),
    )
}

async fn provider(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<String, ApiError> {
    sqlx::query_scalar("SELECT p.provider FROM deployments d JOIN provider_connections p ON p.id=d.provider_connection_id WHERE d.id=$1")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(missing)
}

async fn read(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
    Path(id): Path<Uuid>,
) -> ApiResult {
    let mut tx = resources::catalog_tx(&s, &u, false).await?;
    let provider = provider(&mut tx, id).await?;
    let settings = schedule::load_settings(&mut *tx, id).await?;
    let status = schedule::route_status(&mut *tx, id).await?;
    tx.commit().await?;
    Ok(Json(schedule::settings_document(
        &settings,
        crate::providers::capabilities::accepts_priority_hint(&provider),
        status,
    )))
}

async fn write(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
    Path(id): Path<Uuid>,
    Json(settings): Json<RouteSettings>,
) -> ApiResult {
    // The same approvals the gateway loads at startup (server-controlled).
    let approvals = crate::providers::local::endpoints::ApprovedEndpoints::from_env(
        &std::env::var("GATEWAY_ENV").unwrap_or_else(|_| "production".into()),
    )
    .map_err(|_| {
        ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "Local endpoint approvals are invalid",
        )
    })?;
    replace(&s, &u, id, settings, &approvals).await
}

/// Replace a route's settings under the exclusive catalog lock: settle the
/// metrics credential against the stored one, validate (approved metrics
/// origin, allowlisted references), store and audit.
pub(super) async fn replace(
    s: &Store,
    u: &ManagementPrincipal,
    id: Uuid,
    mut settings: RouteSettings,
    approvals: &crate::providers::local::endpoints::ApprovedEndpoints,
) -> ApiResult {
    let mut tx = resources::catalog_tx(s, u, true).await?;
    let provider = provider(&mut tx, id).await?;
    let stored = schedule::load_settings(&mut *tx, id).await?;
    let refused = |message| ApiError(StatusCode::BAD_REQUEST, message);
    if let Some(m) = &mut settings.metrics {
        m.keep_credential(stored.metrics.as_ref())
            .map_err(refused)?;
    }
    let credential = credential_change(stored.metrics.as_ref(), settings.metrics.as_ref());
    // Naming a secret reference (or sending a stored one to another URL) is
    // the authority that names a provider connection's credential: an admin
    // token needs `catalog:write` for it, not only this route's scope.
    if credential == "set"
        && u.as_admin_token()
            .is_some_and(|token| !token.scopes.iter().any(|scope| scope == "catalog:write"))
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "Setting a metrics credential needs the catalog:write scope",
        ));
    }
    settings
        .validate(
            crate::providers::capabilities::accepts_priority_hint(&provider),
            approvals,
            &s.provider_secrets,
        )
        .map_err(refused)?;
    schedule::save_settings(&mut tx, id, &settings, u.user_id()).await?;
    resources::audit(
        &mut tx,
        u,
        None,
        "batch_scheduling.updated",
        "deployment",
        Some(id),
        json!({
            "max_concurrency": settings.max_concurrency,
            "yield_live_threshold": settings.yield_live_threshold,
            "server_metrics": settings.metrics.is_some(),
            // The kind only: a reference is never audited.
            "server_metrics_auth": settings
                .metrics
                .as_ref()
                .and_then(|m| m.auth.as_ref())
                .map(|a| a.kind),
            "server_metrics_credential": credential,
            "priority": settings.priority,
            "window": settings.window.is_some(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok(ok())
}

/// What a write does to the metrics credential: `kept` (the same one on the
/// same URL), `set` (a credential named, or a stored one on another URL),
/// `removed`, or `none` (none before or after).
fn credential_change(
    stored: Option<&schedule::MetricsGate>,
    written: Option<&schedule::MetricsGate>,
) -> &'static str {
    match (
        stored.filter(|g| g.auth.is_some()),
        written.filter(|g| g.auth.is_some()),
    ) {
        (None, None) => "none",
        (Some(_), None) => "removed",
        (Some(old), Some(new)) if old.url == new.url && old.auth == new.auth => "kept",
        (_, Some(_)) => "set",
    }
}

/// The metrics credential's kind and what the write did to it are recorded
/// on `batch_scheduling.updated` (closed values); references never are.
pub(super) fn audit_field(action: &str, key: &str, value: &Value) -> bool {
    action == "batch_scheduling.updated"
        && match key {
            "server_metrics_auth" => {
                value.is_null() || matches!(value.as_str(), Some("bearer" | "basic"))
            }
            "server_metrics_credential" => {
                matches!(value.as_str(), Some("kept" | "set" | "removed" | "none"))
            }
            _ => false,
        }
}
