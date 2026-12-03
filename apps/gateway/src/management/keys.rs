use super::*;
use crate::auth::NewApiKey;

#[cfg(test)]
#[test]
fn management_openapi_slice6_key_request_vectors() {
    use super::openapi::requests::vectors;
    vectors::<NewKey>(
        "POST",
        "/api/v1/workspaces/{ws}/keys",
        json!({"name":"contract","expires_in_days":30,"service_account_id":Uuid::nil(),"model_ids":[Uuid::nil()],"requests_per_minute":12,"tokens_per_minute":24,"concurrent_requests":2,"concurrent_jobs":1,"budgets":[{"period":"month","amount_microusd":"9007199254740993"}]}),
    );
    vectors::<Expiry>(
        "POST",
        "/api/v1/workspaces/{ws}/keys/{key}/rotate",
        json!({"expires_in_days":30}),
    );
    vectors::<KeyUpdate>(
        "PATCH",
        "/api/v1/workspaces/{ws}/keys/{key}",
        json!({"disabled":true}),
    );
    vectors::<Name>(
        "POST",
        "/api/v1/workspaces/{ws}/service-accounts",
        json!({"name":"contract"}),
    );
    vectors::<Disabled>(
        "PATCH",
        "/api/v1/workspaces/{ws}/service-accounts/{id}",
        json!({"disabled":true}),
    );
}

pub(in crate::management) mod issuance;
pub(in crate::management) use issuance::key_issuance;

/// Display status: revoked (permanent) > expired > disabled (reversible) > active.
pub(super) const KEY_STATUS: &str = "CASE WHEN k.revoked_at IS NOT NULL THEN 'revoked' WHEN k.expires_at IS NOT NULL AND k.expires_at<=now() THEN 'expired' WHEN k.disabled_at IS NOT NULL THEN 'disabled' ELSE 'active' END";
/// Latest admitted attempt of this credential (not the whole lineage).
pub(super) const LAST_USED: &str =
    "(SELECT max(e.started_at) FROM inference_executions e WHERE e.api_key_id=k.id)";
fn key_json() -> String {
    format!(
        "jsonb_build_object('id',k.id,'name',k.name,'issued_to_user_id',k.issued_to_user_id,'service_account_id',k.service_account_id,'created_at',k.created_at,'expires_at',k.expires_at,'revoked_at',k.revoked_at,'disabled_at',k.disabled_at,'status',{KEY_STATUS},'last_used_at',{LAST_USED},'lineage_id',k.governance_key_id,'model_ids',CASE WHEN r.governance_key_id IS NULL THEN NULL ELSE ARRAY(SELECT s.model_id FROM key_model_selections s WHERE s.workspace_id=k.workspace_id AND s.governance_key_id=k.governance_key_id ORDER BY s.model_id) END)"
    )
}
/// Adds `usage` (the lineage's primary key budget and current use) to key rows.
pub(super) async fn with_usage(
    tx: &mut Transaction<'_, Postgres>,
    rows: &mut [Value],
    workspace_field: Option<&str>,
    ws: Uuid,
) -> Result<(), ApiError> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows.iter() {
        let lineage = row["lineage_id"]
            .as_str()
            .and_then(|v| Uuid::parse_str(v).ok())
            .ok_or_else(invalid)?;
        let ws = match workspace_field {
            Some(f) => row[f]["id"]
                .as_str()
                .and_then(|v| Uuid::parse_str(v).ok())
                .ok_or_else(invalid)?,
            None => ws,
        };
        keys.push((ws, lineage));
    }
    let usages = governance::key_usage_batch(tx, &keys).await?;
    for (row, usage) in rows.iter_mut().zip(usages) {
        row["usage"] = usage;
    }
    Ok(())
}
/// Key list paging plus an optional name search (`q`, at most 200 characters).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeyListQuery {
    limit: Option<i64>,
    offset: Option<i64>,
    q: Option<String>,
}
impl KeyListQuery {
    fn bounds(&self) -> Result<(i64, i64, Option<String>), ApiError> {
        let (l, o) = Page {
            limit: self.limit,
            offset: self.offset,
        }
        .bounds()?;
        let q = self.q.as_deref().map(str::trim).filter(|q| !q.is_empty());
        if q.is_some_and(|q| q.chars().count() > 200 || q.chars().any(char::is_control)) {
            return Err(invalid());
        }
        Ok((l, o, q.map(str::to_owned)))
    }
}
pub(super) async fn keys(
    State(s): State<Store>,
    Extension(u): Extension<BrowserPrincipal>,
    Path(ws): Path<Uuid>,
    Query(p): Query<KeyListQuery>,
) -> ApiResult {
    let (mut tx, a) = resources::workspace_snapshot_tx(&s, &u, ws).await?;
    resources::detail_access(&a)?;
    let (l, o, q) = p.bounds()?;
    let mut data:Vec<Value>=sqlx::query_scalar(&format!("SELECT {}||jsonb_build_object('issued_to_name',(SELECT coalesce(nullif(btrim(x.display_name),''),x.email) FROM users x WHERE x.id=k.issued_to_user_id AND (x.id=$3 OR EXISTS(SELECT 1 FROM effective_workspace_memberships em WHERE em.workspace_id=k.workspace_id AND em.user_id=x.id)))) FROM api_keys k LEFT JOIN key_model_restrictions r ON r.workspace_id=k.workspace_id AND r.governance_key_id=k.governance_key_id WHERE k.workspace_id=$1 AND ($2 OR k.issued_to_user_id=$3) AND ($6::text IS NULL OR strpos(lower(k.name),lower($6))>0) ORDER BY k.created_at DESC,k.id LIMIT $4 OFFSET $5",key_json())).bind(ws).bind(a.admin).bind(u.user_id).bind(l).bind(o).bind(q.as_deref()).fetch_all(&mut *tx).await?;
    with_usage(&mut tx, &mut data, None, ws).await?;
    tx.commit().await?;
    Ok(Json(json!({"data":data})))
}
/// One key row with the list's visibility: members their own human keys,
/// shared administrators (personal owner) every key; otherwise 404.
pub(super) async fn key(
    State(s): State<Store>,
    Extension(u): Extension<BrowserPrincipal>,
    Path((ws, id)): Path<(Uuid, Uuid)>,
) -> ApiResult {
    let (mut tx, a) = resources::workspace_snapshot_tx(&s, &u, ws).await?;
    resources::detail_access(&a)?;
    let row: Value = sqlx::query_scalar(&format!("SELECT {}||jsonb_build_object('issued_to_name',(SELECT coalesce(nullif(btrim(x.display_name),''),x.email) FROM users x WHERE x.id=k.issued_to_user_id AND (x.id=$3 OR EXISTS(SELECT 1 FROM effective_workspace_memberships em WHERE em.workspace_id=k.workspace_id AND em.user_id=x.id)))) FROM api_keys k LEFT JOIN key_model_restrictions r ON r.workspace_id=k.workspace_id AND r.governance_key_id=k.governance_key_id WHERE k.workspace_id=$1 AND k.id=$4 AND ($2 OR k.issued_to_user_id=$3)",key_json())).bind(ws).bind(a.admin).bind(u.user_id).bind(id).fetch_optional(&mut *tx).await?.ok_or_else(missing)?;
    let mut rows = [row];
    with_usage(&mut tx, &mut rows, None, ws).await?;
    tx.commit().await?;
    let [row] = rows;
    Ok(Json(row))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeyUpdate {
    disabled: bool,
}
/// Reversible disable/enable. Own human keys, or any key for shared
/// administrators (personal owner: own keys). Revoked keys never re-enable.
pub(super) async fn update_key(
    State(s): State<Store>,
    Extension(u): Extension<BrowserPrincipal>,
    Path((ws, id)): Path<(Uuid, Uuid)>,
    Json(b): Json<KeyUpdate>,
) -> ApiResult {
    let (mut tx, a) = resources::workspace_tx(&s, &u, ws).await?;
    resources::detail_access(&a)?;
    // Admissions of this lineage finish first; later ones see the change.
    let lineage = locks::key_lineages(&mut tx, "id=$2", Some(ws), Some(id)).await?;
    locks::exclusive(&mut tx, lineage).await?;
    let (revoked, issued): (bool, Option<Uuid>) = sqlx::query_as("SELECT revoked_at IS NOT NULL,issued_to_user_id FROM api_keys WHERE workspace_id=$1 AND id=$2 AND ($3 OR issued_to_user_id=$4) FOR NO KEY UPDATE").bind(ws).bind(id).bind(a.admin).bind(u.user_id).fetch_optional(&mut *tx).await?.ok_or_else(missing)?;
    if !(a.admin || (a.member && issued == Some(u.user_id))) {
        return Err(denied());
    }
    if revoked {
        return Err(key_revoked());
    }
    sqlx::query("UPDATE api_keys SET disabled_at=CASE WHEN $3 THEN coalesce(disabled_at,now()) ELSE NULL END WHERE workspace_id=$1 AND id=$2").bind(ws).bind(id).bind(b.disabled).execute(&mut *tx).await?;
    audit(
        &mut tx,
        &u,
        Some(ws),
        if b.disabled {
            "key.disabled"
        } else {
            "key.enabled"
        },
        "key",
        Some(id),
        json!({"disabled":b.disabled}),
    )
    .await?;
    tx.commit().await?;
    Ok(ok())
}
/// Usage totals of one key lineage between two instants (started_at), as a JSON object.
const KEY_TOTALS: &str = "jsonb_build_object('spend_microusd',coalesce(sum(actual_microusd),0)::text,'held_microusd',coalesce(sum(held_microusd) FILTER(WHERE actual_microusd IS NULL AND state IN('pending','unknown')),0)::text,'requests',count(DISTINCT root_request_id) FILTER(WHERE guardrail_parent_request_id IS NULL)::text,'attempts',count(id) FILTER(WHERE guardrail_parent_request_id IS NULL)::text,'unresolved_attempts',count(id) FILTER(WHERE actual_microusd IS NULL)::text)";
/// Key detail: 30-day daily series, today/week/month totals and every
/// applicable budget window. Key lineage scope (rotations continue the series).
pub(super) async fn key_stats(
    State(s): State<Store>,
    Extension(u): Extension<BrowserPrincipal>,
    Path((ws, id)): Path<(Uuid, Uuid)>,
) -> ApiResult {
    use crate::governance::BudgetPeriod;
    use gateway_datetime_compat::{SignedDuration, UtcInstant};
    let (mut tx, a) = resources::workspace_snapshot_tx(&s, &u, ws).await?;
    resources::detail_access(&a)?;
    let (lineage, status, last_used, now): (Uuid, String, Option<UtcInstant>, UtcInstant) =
        sqlx::query_as(&format!(
            "SELECT k.governance_key_id,{KEY_STATUS},{LAST_USED},clock_timestamp() FROM api_keys k WHERE k.workspace_id=$1 AND k.id=$2 AND ($3 OR k.issued_to_user_id=$4)"
        ))
        .bind(ws)
        .bind(id)
        .bind(a.admin)
        .bind(u.user_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(missing)?;
    let (today_start, today_end) = BudgetPeriod::Day.window(now);
    let (week_start, week_end) = BudgetPeriod::Week.window(now);
    let (month_start, month_end) = BudgetPeriod::Month.window(now);
    let daily_start = today_start - SignedDuration::days(29);
    let min_start = daily_start
        .min(today_start)
        .min(week_start)
        .min(month_start);
    let max_end = today_end.max(week_end).max(month_end);
    let (daily, today, week, month): (Value, Value, Value, Value) = sqlx::query_as(&format!(
        "WITH scoped AS (SELECT e.id,e.root_request_id,e.guardrail_parent_request_id,e.started_at,r.actual_microusd,r.held_microusd,r.state FROM inference_executions e LEFT JOIN governance_reservations r ON r.execution_id=e.id WHERE e.workspace_id=$1 AND e.api_key_id IN(SELECT id FROM api_keys WHERE workspace_id=$1 AND governance_key_id=$2) AND e.started_at>=$3 AND e.started_at<$4), \
         by_day AS (SELECT (started_at AT TIME ZONE 'UTC')::date AS day,{KEY_TOTALS} AS t FROM scoped WHERE started_at>=$5 AND started_at<$6 GROUP BY 1) \
         SELECT \
           (SELECT coalesce(jsonb_agg(jsonb_build_object('date',d::date::text,'spend_microusd',coalesce(b.t->>'spend_microusd','0'),'held_microusd',coalesce(b.t->>'held_microusd','0'),'requests',coalesce(b.t->>'requests','0'),'unresolved_attempts',coalesce(b.t->>'unresolved_attempts','0')) ORDER BY d),'[]'::jsonb) FROM generate_series(($7::timestamptz AT TIME ZONE 'UTC')::date-29,($7::timestamptz AT TIME ZONE 'UTC')::date,interval '1 day') d LEFT JOIN by_day b ON b.day=d::date), \
           (SELECT {KEY_TOTALS} FROM scoped WHERE started_at>=$8 AND started_at<$9), \
           (SELECT {KEY_TOTALS} FROM scoped WHERE started_at>=$10 AND started_at<$11), \
           (SELECT {KEY_TOTALS} FROM scoped WHERE started_at>=$12 AND started_at<$13)"
    ))
    .bind(ws)
    .bind(lineage)
    .bind(min_start)
    .bind(max_end)
    .bind(daily_start)
    .bind(today_end)
    .bind(now)
    .bind(today_start)
    .bind(today_end)
    .bind(week_start)
    .bind(week_end)
    .bind(month_start)
    .bind(month_end)
    .fetch_one(&mut *tx)
    .await?;
    let totals = json!({"today": today, "week": week, "month": month});
    let budgets =
        governance::lineage_budget_windows(&mut tx, ws, lineage, a.view_all_activity).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"key_id":id,"lineage_id":lineage,"status":status,"last_used_at":last_used,"daily":daily,"totals":totals,"budgets":budgets}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewKey {
    name: String,
    expires_in_days: i32,
    service_account_id: Option<Uuid>,
    model_ids: Option<Vec<Uuid>>,
    /// Optional initial key-lineage policy (absent/null fields inherit);
    /// validated like the key policy PUT and stored atomically with the key.
    requests_per_minute: Option<i64>,
    tokens_per_minute: Option<i64>,
    concurrent_requests: Option<i64>,
    concurrent_jobs: Option<i64>,
    budgets: Option<Vec<governance::BudgetInput>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Expiry {
    expires_in_days: i32,
}
fn expiry(days: i32) -> Result<(), ApiError> {
    if !(1..=365).contains(&days) {
        return Err(invalid());
    }
    Ok(())
}
async fn insert_key(
    tx: &mut Transaction<'_, Postgres>,
    ws: Uuid,
    user: Option<Uuid>,
    service: Option<Uuid>,
    name: &str,
    days: i32,
    lineage: Option<Uuid>,
) -> Result<NewApiKey, ApiError> {
    let key = NewApiKey::generate()?;
    sqlx::query("INSERT INTO api_keys(id,workspace_id,issued_to_user_id,service_account_id,name,secret_hash,expires_at,governance_key_id) VALUES($1,$2,$3,$4,$5,$6,now()+make_interval(days=>$7),$8)").bind(key.id).bind(ws).bind(user).bind(service).bind(name).bind(key.digest.as_slice()).bind(days).bind(lineage.unwrap_or(key.id)).execute(&mut **tx).await?;
    Ok(key)
}
pub(super) async fn create_key(
    State(s): State<Store>,
    Extension(u): Extension<BrowserPrincipal>,
    Path(ws): Path<Uuid>,
    Json(mut b): Json<NewKey>,
) -> DetailedResult {
    let (mut tx, a) = resources::workspace_tx(&s, &u, ws).await?;
    resources::detail_access(&a)?;
    expiry(b.expires_in_days)?;
    if !valid_name(&b.name) {
        return Err(invalid().into());
    }
    if let Some(ids) = &mut b.model_ids {
        if ids.len() > 200 {
            return Err(invalid().into());
        }
        ids.sort_unstable();
        ids.dedup();
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM models WHERE id=ANY($1) AND workspace_model_allowed($2,id)",
        )
        .bind(&*ids)
        .bind(ws)
        .fetch_one(&mut *tx)
        .await?;
        if n != ids.len() as i64 {
            return Err(invalid().into());
        }
    }
    if let Some(id) = b.service_account_id {
        resources::manage(&a)?;
        if !shared(&a.kind) {
            return Err(denied().into());
        }
        sqlx::query_scalar::<_,Uuid>("SELECT id FROM service_accounts WHERE workspace_id=$1 AND id=$2 AND disabled_at IS NULL FOR UPDATE").bind(ws).bind(id).fetch_optional(&mut *tx).await?.ok_or_else(missing)?;
    } else if !a.member {
        return Err(denied().into());
    } else {
        // Human keys follow Admin > Settings > General's maximum lifetime.
        super::settings::check_human_key_lifetime(&mut tx, b.expires_in_days).await?;
    }
    let limits = governance::initial_key_limits(
        [
            b.requests_per_minute,
            b.tokens_per_minute,
            b.concurrent_requests,
            b.concurrent_jobs,
        ],
        b.budgets.as_deref(),
    )?;
    if let Some(l) = &limits {
        governance::check_initial_key_limits(&mut tx, ws, l).await?;
    }
    // After authority and validation (401/403/404, 400/409), before the key exists.
    let holder = match b.service_account_id {
        Some(account) => issuance::Holder::Service(account),
        None => issuance::Holder::User(u.user_id),
    };
    issuance::check(&mut tx, ws, holder, issuance::Operation::Create).await?;
    let key = insert_key(
        &mut tx,
        ws,
        if b.service_account_id.is_none() {
            Some(u.user_id)
        } else {
            None
        },
        b.service_account_id,
        &b.name,
        b.expires_in_days,
        None,
    )
    .await?;
    // A new lineage has no admissions yet; its lock keeps the canonical
    // order for the restriction and limit rows below.
    locks::exclusive(&mut tx, [locks::Scope::Lineage(key.id)]).await?;
    if let Some(ids) = &b.model_ids {
        sqlx::query(
            "INSERT INTO key_model_restrictions(workspace_id,governance_key_id) VALUES($1,$2)",
        )
        .bind(ws)
        .bind(key.id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO key_model_selections(workspace_id,governance_key_id,model_id) SELECT $1,$2,unnest($3::uuid[])").bind(ws).bind(key.id).bind(ids).execute(&mut *tx).await?;
    }
    if let Some(l) = &limits {
        governance::store_initial_key_limits(&mut tx, &u, ws, key.id, l).await?;
    }
    audit(
        &mut tx,
        &u,
        Some(ws),
        "key.created",
        "key",
        Some(key.id),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    let policy = limits.as_ref().map(governance::json_limits);
    Ok(Json(
        json!({"id":key.id,"token":key.token,"model_ids":b.model_ids,"policy":policy}),
    ))
}
pub(super) async fn revoke_key(
    State(s): State<Store>,
    Extension(u): Extension<BrowserPrincipal>,
    Path((ws, id)): Path<(Uuid, Uuid)>,
) -> ApiResult {
    let (mut tx, a) = resources::workspace_tx(&s, &u, ws).await?;
    resources::detail_access(&a)?;
    // Revocation waits for in-flight admissions of the lineage; no admission
    // after commit can use the key.
    let lineage = locks::key_lineages(&mut tx, "id=$2", Some(ws), Some(id)).await?;
    locks::exclusive(&mut tx, lineage).await?;
    if sqlx::query("UPDATE api_keys SET revoked_at=coalesce(revoked_at,now()) WHERE workspace_id=$1 AND id=$2 AND ($3 OR issued_to_user_id=$4)").bind(ws).bind(id).bind(a.admin).bind(u.user_id).execute(&mut *tx).await?.rows_affected()!=1{return Err(missing())}
    audit(
        &mut tx,
        &u,
        Some(ws),
        "key.revoked",
        "key",
        Some(id),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(ok())
}
/// Pre-extraction key authority. Service keys always require a workspace admin;
/// admins may inspect/manage human keys, but only the holder may rotate one.
/// Handlers still recheck locked authority; this check grants no lease.
pub(super) fn check_key_access(
    u: &impl Actor,
    issued: Option<Uuid>,
    service: Option<Uuid>,
    admin: bool,
    rotate: bool,
) -> Result<(), ApiError> {
    let allowed = if service.is_some() {
        admin
    } else {
        issued == Some(u.user_id()) || (admin && !rotate)
    };
    // Rotating a service key without workspace management is 403
    // (the handler's `manage`), while the key-policy routes (`lineage`) answer
    // 404 for any key outside the caller's reach.
    // A workspace admin sees every key in the workspace's list, so refusing
    // them a rotation hides nothing: 403. Anyone else is refused
    // without learning the key exists.
    if allowed {
        Ok(())
    } else if rotate && (service.is_some() || admin) {
        Err(denied())
    } else {
        Err(missing())
    }
}
pub(super) async fn rotate_key(
    State(s): State<Store>,
    Extension(u): Extension<BrowserPrincipal>,
    Path((ws, id)): Path<(Uuid, Uuid)>,
    Json(b): Json<Expiry>,
) -> DetailedResult {
    let (mut tx, a) = resources::workspace_tx(&s, &u, ws).await?;
    resources::detail_access(&a)?;
    expiry(b.expires_in_days)?;
    let scopes = locks::key_lineages(&mut tx, "id=$2", Some(ws), Some(id)).await?;
    locks::exclusive(&mut tx, scopes).await?;
    let(name,issued,service,lineage,disabled):(String,Option<Uuid>,Option<Uuid>,Uuid,bool)=sqlx::query_as("SELECT name,issued_to_user_id,service_account_id,governance_key_id,disabled_at IS NOT NULL FROM api_keys WHERE workspace_id=$1 AND id=$2 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>now()) FOR NO KEY UPDATE").bind(ws).bind(id).fetch_optional(&mut *tx).await?.ok_or_else(missing)?;
    if disabled {
        return Err(key_disabled().into());
    }
    // Shared inherited authority can revoke human keys, never mint credentials as another person.
    if let Some(service) = service {
        resources::manage(&a)?;
        sqlx::query_scalar::<_,Uuid>("SELECT id FROM service_accounts WHERE workspace_id=$1 AND id=$2 AND disabled_at IS NULL FOR UPDATE").bind(ws).bind(service).fetch_optional(&mut *tx).await?.ok_or_else(denied)?;
    } else if issued != Some(u.user_id) || !a.member {
        return Err(denied().into());
    } else {
        super::settings::check_human_key_lifetime(&mut tx, b.expires_in_days).await?;
    }
    // A rotation mints a credential like a create, so it counts in the same budget.
    // A human key was just checked to be the caller's own (`issued == Some(user)`).
    let holder = match service {
        Some(account) => issuance::Holder::Service(account),
        None => issuance::Holder::User(u.user_id),
    };
    issuance::check(&mut tx, ws, holder, issuance::Operation::Rotate).await?;
    let key = insert_key(
        &mut tx,
        ws,
        issued,
        service,
        &name,
        b.expires_in_days,
        Some(lineage),
    )
    .await?;
    sqlx::query("UPDATE api_keys SET revoked_at=now() WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        &u,
        Some(ws),
        "key.rotated",
        "key",
        Some(key.id),
        json!({"rotation":true}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"id":key.id,"token":key.token})))
}
pub(super) async fn accounts(
    State(s): State<Store>,
    Extension(u): Extension<BrowserPrincipal>,
    Path(ws): Path<Uuid>,
    Query(p): Query<Page>,
) -> ApiResult {
    let (mut tx, a) = resources::workspace_snapshot_tx(&s, &u, ws).await?;
    resources::manage(&a)?;
    if !shared(&a.kind) {
        return Err(invalid());
    }
    let (l, o) = p.bounds()?;
    let data:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',id,'name',name,'disabled_at',disabled_at,'created_at',created_at) FROM service_accounts WHERE workspace_id=$1 ORDER BY name,id LIMIT $2 OFFSET $3").bind(ws).bind(l).bind(o).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({"data":data})))
}
pub(super) async fn create_account(
    State(s): State<Store>,
    Extension(u): Extension<BrowserPrincipal>,
    Path(ws): Path<Uuid>,
    Json(b): Json<Name>,
) -> ApiResult {
    let (mut tx, a) = resources::workspace_tx(&s, &u, ws).await?;
    resources::manage(&a)?;
    if !shared(&a.kind) || !valid_name(&b.name) {
        return Err(invalid());
    }
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO service_accounts(id,workspace_id,name) VALUES($1,$2,$3)")
        .bind(id)
        .bind(ws)
        .bind(b.name)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        &u,
        Some(ws),
        "service_account.created",
        "service_account",
        Some(id),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(identifier(id))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Disabled {
    disabled: bool,
}
pub(super) async fn update_account(
    State(s): State<Store>,
    Extension(u): Extension<BrowserPrincipal>,
    Path((ws, id)): Path<(Uuid, Uuid)>,
    Json(b): Json<Disabled>,
) -> ApiResult {
    let (mut tx, a) = resources::workspace_tx(&s, &u, ws).await?;
    resources::manage(&a)?;
    if !shared(&a.kind) {
        return Err(invalid());
    }
    // The workspace (service-account keys authorize through it), then the
    // lineages of the account's keys (revoked below).
    let mut scopes =
        locks::key_lineages(&mut tx, "service_account_id=$2", Some(ws), Some(id)).await?;
    scopes.push(locks::Scope::Workspace(ws));
    locks::exclusive(&mut tx, scopes).await?;
    if sqlx::query("UPDATE service_accounts SET disabled_at=CASE WHEN $3 THEN coalesce(disabled_at,now()) ELSE NULL END WHERE workspace_id=$1 AND id=$2").bind(ws).bind(id).bind(b.disabled).execute(&mut *tx).await?.rows_affected()!=1{return Err(missing())}
    if b.disabled {
        sqlx::query("UPDATE api_keys SET revoked_at=coalesce(revoked_at,now()) WHERE workspace_id=$1 AND service_account_id=$2").bind(ws).bind(id).execute(&mut *tx).await?;
    }
    audit(
        &mut tx,
        &u,
        Some(ws),
        "service_account.updated",
        "service_account",
        Some(id),
        json!({"disabled":b.disabled}),
    )
    .await?;
    tx.commit().await?;
    Ok(ok())
}
