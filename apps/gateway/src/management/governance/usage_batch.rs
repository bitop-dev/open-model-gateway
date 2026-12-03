//! Set-based batch lookups for key usage summaries and workspace budget windows.
use std::collections::{BTreeSet, HashMap};

use gateway_datetime_compat::UtcInstant;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::policies::Budgets;
use super::*;
use crate::governance::{
    BudgetPeriod,
    totals::{BudgetReport, Consumption, Scope as UsageScope, read, read_budget_report},
};

fn parse_period(period: &str) -> Result<BudgetPeriod, ApiError> {
    BudgetPeriod::parse(period).ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "Stored policy is invalid",
    ))
}

/// Formats one budget window entry identically for single-workspace policy
/// responses and batched workspace summaries.
#[allow(clippy::too_many_arguments)]
pub(super) fn budget_window_json(
    layer: &str,
    period: BudgetPeriod,
    amount: i64,
    visible: bool,
    created: UtcInstant,
    report: Option<BudgetReport>,
    now: UtcInstant,
) -> Value {
    let (start, end) = period.window(now);
    let used = report.map(|r| r.used().to_string());
    let unresolved = report.map(|r| r.unresolved);
    let remaining = report.and_then(|r| r.remaining(amount));
    let status = if !visible {
        "restricted"
    } else {
        match report {
            None => "unknown",
            Some(r) if r.unknown_cost_requests > 0 => "unknown",
            Some(_) => "known",
        }
    };
    let exhausted = used
        .as_deref()
        .and_then(|u| u.parse::<i128>().ok())
        .map(|u| u >= i128::from(amount));
    let lifetime = period == BudgetPeriod::Lifetime;
    json!({
        "layer": layer,
        "period": period.as_str(),
        "amount_microusd": amount.to_string(),
        "monthly_budget_microusd": amount.to_string(),
        "budget_period": period.as_str(),
        "window_start": if lifetime { created } else { start },
        "window_end": if lifetime { None } else { Some(end) },
        "usage_visible": visible,
        "used_microusd": used,
        "unresolved_usage": unresolved,
        "exhausted": exhausted,
        "settled_microusd": report.map(|r| r.settled_microusd.to_string()),
        "pending_held_microusd": report.map(|r| r.pending_held_microusd.to_string()),
        "unknown_held_microusd": report.map(|r| r.unknown_held_microusd.to_string()),
        "unknown_cost_requests": report.map(|r| r.unknown_cost_requests.to_string()),
        "remaining_microusd": remaining,
        "headroom_status": status,
    })
}

/// Primary (smallest) key-layer budget and current use for every `(workspace, lineage)`
/// pair in `items`, returned in input order using constant set-based queries.
pub(crate) async fn key_usage_batch(
    tx: &mut Transaction<'_, Postgres>,
    items: &[(Uuid, Uuid)],
) -> Result<Vec<Value>, ApiError> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let now: UtcInstant = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await?;
    let ws_ids: Vec<Uuid> = items.iter().map(|(ws, _)| *ws).collect();
    let lineage_ids: Vec<Uuid> = items.iter().map(|(_, lineage)| *lineage).collect();
    let budget_rows: Vec<(Uuid, Uuid, String, i64)> = sqlx::query_as(
        "SELECT b.workspace_id,b.governance_key_id,b.period,b.amount_microusd \
         FROM policy_budgets b \
         JOIN (SELECT DISTINCT ws,lineage FROM unnest($1::uuid[],$2::uuid[]) AS q(ws,lineage)) q \
           ON b.workspace_id=q.ws AND b.governance_key_id=q.lineage \
         WHERE b.layer='key' AND b.kind IS NULL",
    )
    .bind(&ws_ids)
    .bind(&lineage_ids)
    .fetch_all(&mut **tx)
    .await?;
    let mut budgets_by_key: HashMap<(Uuid, Uuid), Budgets> = HashMap::new();
    for (ws, lineage, period, amount) in budget_rows {
        budgets_by_key
            .entry((ws, lineage))
            .or_default()
            .insert(parse_period(&period)?, amount);
    }

    let mut selections = Vec::with_capacity(items.len());
    let mut unique_windows: Vec<(UsageScope, BudgetPeriod)> = Vec::new();
    let mut window_index: HashMap<(Uuid, BudgetPeriod), usize> = HashMap::new();
    let mut lifetime_keys: BTreeSet<(Uuid, Uuid)> = BTreeSet::new();
    for &(ws, lineage) in items {
        let (period, limit) = budgets_by_key
            .get(&(ws, lineage))
            .and_then(|b| b.iter().min_by_key(|(p, a)| (**a, **p)))
            .map_or((BudgetPeriod::Month, None), |(p, a)| (*p, Some(*a)));
        let idx = *window_index.entry((lineage, period)).or_insert_with(|| {
            let idx = unique_windows.len();
            unique_windows.push((UsageScope::KeyLineage(lineage), period));
            idx
        });
        if period == BudgetPeriod::Lifetime {
            lifetime_keys.insert((ws, lineage));
        }
        selections.push((ws, lineage, period, limit, idx));
    }

    let consumptions: Vec<Consumption> = read(tx, &unique_windows, now).await?;
    let created_by_key: HashMap<(Uuid, Uuid), UtcInstant> = if lifetime_keys.is_empty() {
        HashMap::new()
    } else {
        let l_ws: Vec<Uuid> = lifetime_keys.iter().map(|(w, _)| *w).collect();
        let l_ids: Vec<Uuid> = lifetime_keys.iter().map(|(_, l)| *l).collect();
        let rows: Vec<(Uuid, Uuid, UtcInstant)> = sqlx::query_as(
            "SELECT k.workspace_id,k.governance_key_id,min(k.created_at) \
             FROM api_keys k \
             JOIN unnest($1::uuid[],$2::uuid[]) AS q(ws,lineage) \
               ON k.workspace_id=q.ws AND k.governance_key_id=q.lineage \
             GROUP BY k.workspace_id,k.governance_key_id",
        )
        .bind(&l_ws)
        .bind(&l_ids)
        .fetch_all(&mut **tx)
        .await?;
        rows.into_iter().map(|(w, l, t)| ((w, l), t)).collect()
    };

    let mut out = Vec::with_capacity(items.len());
    for (ws, lineage, period, limit, idx) in selections {
        let c = consumptions.get(idx).copied().unwrap_or_default();
        let (start, end) = period.window(now);
        let lifetime = period == BudgetPeriod::Lifetime;
        let start = if lifetime {
            *created_by_key.get(&(ws, lineage)).ok_or_else(invalid)?
        } else {
            start
        };
        out.push(json!({
            "period": period.as_str(),
            "used_microusd": c.used_microusd.to_string(),
            "limit_microusd": limit.map(|a| a.to_string()),
            "window_start": start,
            "window_end": if lifetime { None } else { Some(end) },
            "unresolved_usage": c.unresolved,
        }));
    }
    Ok(out)
}

/// Workspace-wide platform and local budget windows for a set of workspaces
/// in constant set-based queries (callers must hold workspace-wide visibility
/// for every supplied workspace).
pub(crate) async fn workspace_budget_windows_batch(
    tx: &mut Transaction<'_, Postgres>,
    workspaces: &[Uuid],
    now: UtcInstant,
) -> Result<HashMap<Uuid, Vec<Value>>, ApiError> {
    let unique: Vec<Uuid> = workspaces
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if unique.is_empty() {
        return Ok(HashMap::new());
    }
    let ws_rows: Vec<(Uuid, String, UtcInstant, bool)> = sqlx::query_as(
        "SELECT w.id,w.kind,w.created_at,\
                EXISTS(SELECT 1 FROM workspace_platform_policy_overrides o WHERE o.workspace_id=w.id) \
         FROM workspaces w \
         WHERE w.id=ANY($1) AND w.disabled_at IS NULL",
    )
    .bind(&unique)
    .fetch_all(&mut **tx)
    .await?;
    if ws_rows.len() != unique.len() {
        return Err(missing());
    }
    let kinds: Vec<String> = ws_rows
        .iter()
        .map(|(_, k, _, _)| k.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    type BudgetRow = (String, Option<String>, Option<Uuid>, String, i64);
    let budget_rows: Vec<BudgetRow> = sqlx::query_as(
        "SELECT layer,kind,workspace_id,period,amount_microusd \
         FROM policy_budgets \
         WHERE (layer='type' AND kind=ANY($1)) \
            OR (layer IN ('override','local') AND workspace_id=ANY($2))",
    )
    .bind(&kinds)
    .bind(&unique)
    .fetch_all(&mut **tx)
    .await?;

    let mut type_budgets: HashMap<String, Budgets> = HashMap::new();
    let mut override_budgets: HashMap<Uuid, Budgets> = HashMap::new();
    let mut local_budgets: HashMap<Uuid, Budgets> = HashMap::new();
    for (layer, kind, ws, period, amount) in budget_rows {
        let period = parse_period(&period)?;
        match (layer.as_str(), kind, ws) {
            ("type", Some(k), _) => {
                type_budgets.entry(k).or_default().insert(period, amount);
            }
            ("override", _, Some(w)) => {
                override_budgets
                    .entry(w)
                    .or_default()
                    .insert(period, amount);
            }
            ("local", _, Some(w)) => {
                local_budgets.entry(w).or_default().insert(period, amount);
            }
            _ => {}
        }
    }

    let empty = Budgets::new();
    let mut windows: Vec<(UsageScope, BudgetPeriod)> = Vec::new();
    for (ws, kind, _, has_override) in &ws_rows {
        let platform = if *has_override {
            override_budgets.get(ws).unwrap_or(&empty)
        } else {
            type_budgets.get(kind).unwrap_or(&empty)
        };
        let local = local_budgets.get(ws).unwrap_or(&empty);
        for period in platform.keys().chain(local.keys()) {
            windows.push((UsageScope::Workspace(*ws), *period));
        }
    }
    let mut facts = read_budget_report(tx, &windows, now).await?.into_iter();
    let mut out = HashMap::with_capacity(ws_rows.len());
    for (ws, kind, created, has_override) in ws_rows {
        let platform = if has_override {
            override_budgets.get(&ws).unwrap_or(&empty)
        } else {
            type_budgets.get(&kind).unwrap_or(&empty)
        };
        let local = local_budgets.get(&ws).unwrap_or(&empty);
        let mut entries = Vec::with_capacity(platform.len() + local.len());
        for (layer, budgets) in [("platform", platform), ("local", local)] {
            for (&period, &amount) in budgets {
                let report = facts.next().ok_or(ApiError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Budget report unavailable",
                ))?;
                entries.push(budget_window_json(
                    layer, period, amount, true, created, report, now,
                ));
            }
        }
        out.insert(ws, entries);
    }
    Ok(out)
}
