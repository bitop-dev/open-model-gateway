//! Preflight for the declared access level, before extraction. Handlers retain
//! object checks and live authority rechecks under their own transaction locks.
//!
//! Admin-token preflight enforces the route scope and IP allowlist.
//! Admitted attempts get audit start and completion records, including
//! authorization denials. Start is recorded before dispatch and completion
//! before returning.
use super::*;
use crate::{
    http::RequestId,
    identity::{AdminTokenContext, ManagementPrincipal},
    route_policy::{self, Access, TokenPolicy, TokenScope},
};
use axum::{
    extract::{FromRequestParts, MatchedPath, RawPathParams, Request},
    middleware::Next,
};

/// Single-statement preflight check directly on `&s.pool`: PostgreSQL evaluates
/// every single `SELECT` in its own atomic read-only MVCC snapshot and returns
/// the connection to the pool immediately, avoiding the `BEGIN`/`SET TRANSACTION`
/// /`ROLLBACK` round trips while preserving live authority checks.
async fn workspace_report_admin_preflight(
    s: &Store,
    u: &impl Actor,
    ws: Uuid,
) -> Result<(), ApiError> {
    let (kind, owner, is_admin): (Option<String>, Option<Uuid>, bool) = sqlx::query_as(
        "SELECT w.kind,w.owner_user_id,EXISTS(SELECT FROM effective_workspace_memberships m WHERE m.workspace_id=w.id AND m.user_id=p.user_id AND m.role IN ('owner','admin')) FROM effective_platform_roles p LEFT JOIN workspaces w ON w.id=$2 AND w.disabled_at IS NULL AND (w.kind<>'personal' OR w.owner_user_id=p.user_id) WHERE p.user_id=$1",
    )
    .bind(u.user_id())
    .bind(ws)
    .fetch_optional(&s.pool)
    .await?
    .ok_or_else(denied)?;
    let kind = kind.ok_or_else(missing)?;
    if kind == "personal" && owner == Some(u.user_id()) {
        return Ok(());
    }
    if !shared(&kind) || !is_admin {
        return Err(denied());
    }
    Ok(())
}

async fn workspace_platform_write_preflight(
    s: &Store,
    u: &impl Actor,
    ws: Uuid,
) -> Result<(), ApiError> {
    type Row = (String, Option<String>, Option<Uuid>, Option<bool>);
    let (role, kind, owner, disabled): Row = sqlx::query_as(
        "SELECT p.role,w.kind,w.owner_user_id,w.disabled_at IS NOT NULL FROM effective_platform_roles p LEFT JOIN workspaces w ON w.id=$2 AND p.role='admin' WHERE p.user_id=$1",
    )
    .bind(u.user_id())
    .bind(ws)
    .fetch_optional(&s.pool)
    .await?
    .ok_or_else(denied)?;
    if role != "admin" {
        return Err(denied());
    }
    let a = resources::workspace_authority(
        u.user_id(),
        &role,
        kind.ok_or_else(missing)?,
        owner,
        disabled.ok_or_else(missing)?,
        None,
        false,
    )?;
    debug_assert!(a.platform_writer);
    a.metadata_read()
}

async fn workspace_preflight(
    s: &Store,
    u: &impl Actor,
    access: Access,
    ws: Uuid,
    key: Option<Uuid>,
) -> Result<(), ApiError> {
    let allow_disabled = matches!(
        access,
        Access::WorkspaceMetadata | Access::WorkspaceAdminOrReader
    );
    let key_id = if matches!(access, Access::WorkspaceKey | Access::WorkspaceKeyRotate) {
        key
    } else {
        None
    };
    type Row = (
        String,
        Option<String>,
        Option<Uuid>,
        Option<bool>,
        Option<String>,
        Option<Uuid>,
        Option<Uuid>,
        Option<Uuid>,
    );
    let (role, kind, owner_user, disabled, membership, key_found, key_issued, key_service): Row =
        sqlx::query_as(
            "SELECT p.role,w.kind,w.owner_user_id,w.disabled_at IS NOT NULL,m.role,k.id,k.issued_to_user_id,k.service_account_id FROM effective_platform_roles p LEFT JOIN workspaces w ON w.id=$2 LEFT JOIN effective_workspace_memberships m ON m.workspace_id=w.id AND m.user_id=p.user_id LEFT JOIN api_keys k ON $3::uuid IS NOT NULL AND k.workspace_id=w.id AND k.id=$3 WHERE p.user_id=$1",
        )
        .bind(u.user_id())
        .bind(ws)
        .bind(key_id)
        .fetch_optional(&s.pool)
        .await?
        .ok_or_else(denied)?;
    let a = resources::workspace_authority(
        u.user_id(),
        &role,
        kind.ok_or_else(missing)?,
        owner_user,
        disabled.ok_or_else(missing)?,
        membership,
        allow_disabled,
    )?;
    match access {
        Access::WorkspaceMetadata => a.metadata_read(),
        Access::WorkspaceMember => resources::detail_access(&a),
        Access::WorkspaceKey | Access::WorkspaceKeyRotate => {
            resources::detail_access(&a)?;
            let _ = key.ok_or_else(missing)?;
            if key_found.is_none() {
                return Err(missing());
            }
            keys::check_key_access(
                u,
                key_issued,
                key_service,
                a.admin,
                access == Access::WorkspaceKeyRotate,
            )
        }
        Access::WorkspaceAdmin => resources::manage(&a),
        Access::WorkspaceAdminOrReader if a.admin || (a.platform_reader && shared(&a.kind)) => {
            Ok(())
        }
        _ => Err(denied()),
    }
}

async fn database_access(
    s: &Store,
    u: &impl Actor,
    access: Access,
    ws: Option<Uuid>,
    key: Option<Uuid>,
) -> Result<(), ApiError> {
    if access == Access::Browser {
        return Ok(());
    } // authenticate_management checked entitlement.
    if matches!(
        access,
        Access::Anonymous
            | Access::Health
            | Access::InferenceKey
            | Access::Scim
            | Access::BrowserLogout
    ) {
        // These use separate routers; accidental management merges fail closed.
        return Err(denied());
    }
    match access {
        Access::PlatformRead | Access::PlatformWrite => {
            let role: String =
                sqlx::query_scalar("SELECT role FROM effective_platform_roles WHERE user_id=$1")
                    .bind(u.user_id())
                    .fetch_optional(&s.pool)
                    .await?
                    .ok_or_else(denied)?;
            if role == "admin" || (access == Access::PlatformRead && role == "auditor") {
                Ok(())
            } else {
                Err(denied())
            }
        }
        Access::WorkspaceReportAdmin => {
            workspace_report_admin_preflight(s, u, ws.ok_or_else(missing)?).await
        }
        Access::WorkspacePlatformWrite => {
            workspace_platform_write_preflight(s, u, ws.ok_or_else(missing)?).await
        }
        _ => workspace_preflight(s, u, access, ws.ok_or_else(missing)?, key).await,
    }
}

/// Everything an `admin_token_attempts` row (start or completion) needs,
/// bundled so [`record_attempt`] takes one argument per *kind* of fact
/// rather than one per column.
struct Attempt<'a> {
    request_id: Uuid,
    token_id: Uuid,
    owner_user_id: Uuid,
    method: &'a str,
    template: &'a str,
    required_scope: Option<&'static str>,
    outcome: &'static str,
}
async fn record_attempt(
    pool: &sqlx::PgPool,
    phase: &'static str,
    attempt: &Attempt<'_>,
    status: Option<u16>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO admin_token_attempts(id,request_id,phase,token_id,owner_user_id,route_method,route_template,required_scope,outcome,status_code) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(Uuid::new_v4())
    .bind(attempt.request_id)
    .bind(phase)
    .bind(attempt.token_id)
    .bind(attempt.owner_user_id)
    .bind(attempt.method)
    .bind(attempt.template)
    .bind(attempt.required_scope)
    .bind(attempt.outcome)
    .bind(status.map(|s| s as i16))
    .execute(pool)
    .await?;
    Ok(())
}

fn audit_unavailable() -> ApiError {
    ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "Audit storage unavailable; the request was not processed",
    )
}

/// The admin-token half of [`require_route_access`]: scope, IP allowlist and
/// every admitted attempt audited individually, start before dispatch and
/// completion before returning. Audit failure prevents dispatch (a failed
/// start insert never calls `next`) or, for a failed completion insert,
/// replaces an otherwise-successful response with 503 rather than let an
/// unaudited attempt go out silently. A `BrowserPrincipal` is never
/// manufactured: the handler extension inserted below (only when the route
/// is admitted) is `ManagementPrincipal::AdminToken`.
async fn handle_admin_token(
    s: Store,
    context: AdminTokenContext,
    request_id: Uuid,
    mut parts: axum::http::request::Parts,
    body: axum::body::Body,
    next: Next,
) -> Response {
    let method = parts.method.clone();
    let template = parts
        .extensions
        .get::<MatchedPath>()
        .map_or_else(String::new, |p| p.as_str().to_owned());
    let decision = route_policy::token_policy(method.as_str(), &template);
    let access = route_policy::lookup(method.as_str(), &template);
    let required_scope = match decision {
        Some(TokenPolicy::Scope(scope)) => Some(scope),
        _ => None,
    };
    // The authorization decision for this attempt: `Ok(())` admits it;
    // `Err` refuses it. A refusal is either an ordinary, expected decision
    // (403/404/409/...) or, when the underlying failure is infrastructure
    // (a pool/view/storage error -- `ApiError`'s own `From<sqlx::Error>`
    // already maps those to a 5xx), a distinct "error" outcome reported at
    // its own status rather than collapsed into a misleading 403.
    let mut authorization: Result<(), ApiError> = Err(denied());
    if let (Some(scope), Some(access)) = (required_scope, access) {
        let scope_ok = context.scopes.iter().any(|s| s.as_str() == scope.as_str());
        let ip_ok = crate::admin_tokens::ip_allowed(
            context.ip_allowlist.as_deref(),
            context.client_address,
        );
        if scope_ok && ip_ok {
            let ws = workspace_param(&mut parts, &s, access).await;
            let key = key_param(&mut parts, &s, access).await;
            let principal = ManagementPrincipal::AdminToken(context.clone());
            authorization = database_access(&s, &principal, access, ws, key).await;
        }
    }
    let allowed = authorization.is_ok();
    let (outcome, early_response): (&'static str, Option<Response>) = match authorization {
        Ok(()) => ("allowed", None),
        Err(error) => {
            if error.0.is_server_error() {
                // Normalize to 503, never whatever other 5xx the
                // underlying failure happened to carry: the client-facing
                // contract for an infrastructure error is always 503 with
                // outcome 'error', not an incidental 500 or
                // any other server-error status a future error source
                // might construct. The expected-refusal branch below
                // keeps the original status exactly as returned.
                (
                    "error",
                    Some(ApiError(StatusCode::SERVICE_UNAVAILABLE, error.1).into_response()),
                )
            } else {
                ("denied", Some(error.into_response()))
            }
        }
    };
    let required_scope_str = required_scope.map(TokenScope::as_str);
    let attempt = Attempt {
        request_id,
        token_id: context.token_id,
        owner_user_id: context.owner_user_id,
        method: method.as_str(),
        template: &template,
        required_scope: required_scope_str,
        outcome,
    };
    if let Err(error) = record_attempt(&s.pool, "start", &attempt, None).await {
        crate::management::log_storage_error(&error);
        return audit_unavailable().into_response();
    }
    let mut response = match early_response {
        Some(early) => early,
        None => {
            if let Err(error) = s
                .touch_admin_token_use(context.token_id, context.client_address)
                .await
            {
                tracing::warn!(%error, "could not record admin token use");
            }
            parts
                .extensions
                .insert(ManagementPrincipal::AdminToken(context.clone()));
            next.run(Request::from_parts(parts, body)).await
        }
    };
    let status = response.status().as_u16();
    if let Err(error) = record_attempt(&s.pool, "completion", &attempt, Some(status)).await {
        crate::management::log_storage_error(&error);
        response = if allowed {
            // Dispatch has already returned, so a write may have committed even
            // though its completion record failed. Never claim it was not processed.
            ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "Audit completion unavailable; the request may have completed. Check the resource before retrying",
            )
            .into_response()
        } else {
            // A denied or failed-preflight request never reached its handler.
            audit_unavailable().into_response()
        };
    }
    response
}

pub(super) async fn require_route_access(
    State(s): State<Store>,
    request: Request,
    next: Next,
) -> Response {
    let (mut parts, body) = request.into_parts();
    let Some(principal) = parts.extensions.get::<ManagementPrincipal>().cloned() else {
        return denied().into_response();
    };
    if parts.extensions.get::<MatchedPath>().is_none() {
        return denied().into_response();
    }
    match principal {
        ManagementPrincipal::AdminToken(context) => {
            let request_id = parts
                .extensions
                .get::<RequestId>()
                .map_or_else(Uuid::new_v4, |id| id.0);
            handle_admin_token(s, context, request_id, parts, body, next).await
        }
        ManagementPrincipal::Browser(u) => {
            let method = parts.method.clone();
            let path = parts
                .extensions
                .get::<MatchedPath>()
                .expect("checked above")
                .as_str()
                .to_owned();
            let result = async {
                // Exact router template and method, never an untrusted URL prefix.
                let access = route_policy::lookup(method.as_str(), &path).ok_or_else(denied)?;
                let ws = workspace_param(&mut parts, &s, access).await;
                let key = key_param(&mut parts, &s, access).await;
                database_access(&s, &u, access, ws, key).await
            }
            .await;
            match result {
                Ok(()) => next.run(Request::from_parts(parts, body)).await,
                Err(error) => error.into_response(),
            }
        }
    }
}

fn workspace_scoped(access: Access) -> bool {
    matches!(
        access,
        Access::WorkspaceMetadata
            | Access::WorkspaceMember
            | Access::WorkspaceKey
            | Access::WorkspaceKeyRotate
            | Access::WorkspaceAdmin
            | Access::WorkspaceReportAdmin
            | Access::WorkspaceAdminOrReader
            | Access::WorkspacePlatformWrite
    )
}

async fn workspace_param(
    parts: &mut axum::http::request::Parts,
    s: &Store,
    access: Access,
) -> Option<Uuid> {
    if !workspace_scoped(access) {
        return None;
    }
    let params = RawPathParams::from_request_parts(parts, s).await.ok()?;
    params
        .iter()
        .find(|(n, _)| *n == "ws")
        .and_then(|(_, value)| Uuid::parse_str(value).ok())
}

async fn key_param(
    parts: &mut axum::http::request::Parts,
    s: &Store,
    access: Access,
) -> Option<Uuid> {
    if !matches!(access, Access::WorkspaceKey | Access::WorkspaceKeyRotate) {
        return None;
    }
    let params = RawPathParams::from_request_parts(parts, s).await.ok()?;
    params
        .iter()
        .find(|(n, _)| *n == "key")
        .and_then(|(_, value)| Uuid::parse_str(value).ok())
}
