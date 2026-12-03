//! Reading stored guardrail rule sets (0092), shared by the management routes
//! and the engine's policy cache. Stored values come from the tables' CHECK
//! constraints; one this release does not know is `Unreadable`, never a
//! silently skipped rule.
use sqlx::PgConnection;
use uuid::Uuid;

use super::policy::{Layer, RuleSet, StoredRule};

/// A stored value this release cannot read.
#[derive(Clone, Copy, Debug)]
pub struct Unreadable;

/// A stored `guardrail_rules` row (the columns of `RULE_COLUMNS`).
#[derive(sqlx::FromRow)]
struct RuleRow {
    id: Uuid,
    tightens_rule_id: Option<Uuid>,
    name: Option<String>,
    protection: Option<String>,
    detector_kind: Option<String>,
    detector_ref: Option<String>,
    categories: Option<Vec<String>>,
    input_action: Option<String>,
    redact_scope: Option<String>,
    output_mode: Option<String>,
    threshold: Option<i32>,
    on_error: Option<String>,
    timeout_ms: Option<i32>,
    workloads: Option<Vec<String>>,
    uninspectable: Option<String>,
    patterns: Vec<String>,
    kinds: Vec<String>,
    detector_scope: Option<String>,
    rubric: Option<String>,
}
#[derive(sqlx::FromRow)]
struct BatchedRuleRow {
    rule_set_id: Uuid,
    #[sqlx(flatten)]
    rule: RuleRow,
}
const RULE_COLUMNS: &str = "id,tightens_rule_id,name,protection,detector_kind,detector_ref,categories,input_action,redact_scope,output_mode,(threshold*1000)::int AS threshold,on_error,timeout_ms,workloads,uninspectable,patterns,kinds,rubric,detector_scope";

fn names<T: Copy + Ord>(
    parse: fn(&str) -> Option<T>,
    v: &[String],
) -> Option<std::collections::BTreeSet<T>> {
    v.iter().map(|s| parse(s)).collect()
}
/// An optional stored value: absent, or one this release reads.
fn stored<T>(v: Option<&str>, parse: fn(&str) -> Option<T>) -> Result<Option<T>, Unreadable> {
    v.map(|v| parse(v).ok_or(Unreadable)).transpose()
}
/// A stored row as an entry. Values come from the table's CHECK constraints;
/// anything unknown is a storage error (never a silently skipped rule).
fn decode(row: RuleRow) -> Result<StoredRule, Unreadable> {
    use super::policy::*;
    let bad = || Unreadable;
    let RuleRow {
        id,
        tightens_rule_id: tightens,
        name,
        protection,
        detector_kind: kind,
        detector_ref: reference,
        categories,
        input_action: input,
        redact_scope: scope,
        output_mode: output,
        threshold,
        on_error,
        timeout_ms: timeout,
        workloads,
        uninspectable,
        patterns: pats,
        kinds,
        detector_scope,
        rubric,
    } = row;
    let detector_scope = stored(detector_scope.as_deref(), DetectorScope::parse)?;
    let threshold = threshold
        .map(|t| u16::try_from(t).map_err(|_| bad()))
        .transpose()?;
    let entry = match tightens {
        Some(target) => Entry::Tightens(
            target,
            Tightening {
                input_action: stored(input.as_deref(), InputAction::parse)?,
                output_mode: stored(output.as_deref(), OutputMode::parse)?,
                on_error: stored(on_error.as_deref(), OnError::parse)?,
                threshold,
                uninspectable: stored(uninspectable.as_deref(), Uninspectable::parse)?,
                scope: detector_scope,
            },
        ),
        None => Entry::Rule(Box::new(Rule {
            name: name.ok_or_else(bad)?,
            protection: protection
                .as_deref()
                .and_then(Protection::parse)
                .ok_or_else(bad)?,
            detector: Detector {
                kind: kind
                    .as_deref()
                    .and_then(DetectorKind::parse)
                    .ok_or_else(bad)?,
                categories: categories
                    .as_deref()
                    .and_then(|c| names(Category::parse, c))
                    .ok_or_else(bad)?,
                patterns: pats,
                kinds: names(Kind::parse, &kinds).ok_or_else(bad)?,
                reference,
                scope: detector_scope,
                rubric,
            },
            input_action: input
                .as_deref()
                .and_then(InputAction::parse)
                .ok_or_else(bad)?,
            redact_scope: scope
                .as_deref()
                .and_then(RedactScope::parse)
                .ok_or_else(bad)?,
            output_mode: output
                .as_deref()
                .and_then(OutputMode::parse)
                .ok_or_else(bad)?,
            threshold,
            on_error: on_error
                .as_deref()
                .and_then(OnError::parse)
                .ok_or_else(bad)?,
            timeout_ms: timeout
                .map(|t| u32::try_from(t).map_err(|_| bad()))
                .transpose()?,
            workloads: workloads
                .as_deref()
                .and_then(|w| names(Workload::parse, w))
                .ok_or_else(bad)?,
            uninspectable: uninspectable
                .as_deref()
                .and_then(Uninspectable::parse)
                .ok_or_else(bad)?,
        })),
    };
    Ok(StoredRule { id, entry })
}

/// Where a rule set lives.
#[derive(Clone, Copy)]
pub enum Scope<'a> {
    Type(&'a str),
    Override(Uuid),
    Local(Uuid),
}
impl Scope<'_> {
    pub fn layer(self) -> Layer {
        match self {
            Self::Type(_) => Layer::TypeDefault,
            Self::Override(_) => Layer::WorkspaceOverride,
            Self::Local(_) => Layer::WorkspaceLocal,
        }
    }
}

/// One rule set and its rules, in order; `Ok(Err(Unreadable))` for a stored
/// value this release does not know.
pub async fn load(
    conn: &mut PgConnection,
    scope: Scope<'_>,
) -> Result<Result<Option<RuleSet>, Unreadable>, sqlx::Error> {
    let (kind, ws) = match scope {
        Scope::Type(k) => (Some(k), None),
        Scope::Override(w) | Scope::Local(w) => (None, Some(w)),
    };
    let head: Option<(Uuid, i64, Option<bool>)> = sqlx::query_as(
        "SELECT id,revision,local_only FROM guardrail_rule_sets WHERE layer=$1 AND kind IS NOT DISTINCT FROM $2 AND workspace_id IS NOT DISTINCT FROM $3",
    )
    .bind(scope.layer().as_str())
    .bind(kind)
    .bind(ws)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((id, revision, local_only)) = head else {
        return Ok(Ok(None));
    };
    let rows: Vec<RuleRow> = sqlx::query_as(&format!(
        "SELECT {RULE_COLUMNS} FROM guardrail_rules WHERE rule_set_id=$1 ORDER BY position"
    ))
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    let rules = match rows.into_iter().map(decode).collect::<Result<_, _>>() {
        Ok(rules) => rules,
        Err(e) => return Ok(Err(e)),
    };
    Ok(Ok(Some(RuleSet {
        id,
        layer: scope.layer(),
        revision,
        local_only,
        rules,
    })))
}

/// A workspace's stored layers: its platform layer (the override if one
/// exists, else its kind's type default) and its local layer, with the heads
/// they were read at. Heads and rules come from one snapshot (one
/// `REPEATABLE READ, READ ONLY` transaction), so a set removed or changed
/// between the reads can never come back as a set without its rules (an
/// empty override would shadow the type default).
pub async fn workspace_layers(
    conn: &mut PgConnection,
    workspace: Uuid,
) -> Result<(Heads, Result<Layers, Unreadable>), sqlx::Error> {
    use sqlx::Connection as _;
    let mut tx = conn.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let heads = workspace_heads(&mut tx, workspace).await?;
    #[cfg(test)]
    tests_pause::between_reads(workspace).await;
    let layers = layers_of(&mut tx, heads.clone()).await?;
    tx.commit().await?;
    Ok((heads, layers))
}

/// A platform layer and a local layer.
pub type Layers = (Option<RuleSet>, Option<RuleSet>);

/// The rule sets that apply to a workspace: id, layer, revision and
/// `local_only` (one statement). Every change of a set or its rules moves
/// its revision (0092), and a kind change selects another type default, so
/// equal heads mean an equal policy.
pub type Heads = Vec<(Uuid, String, i64, Option<bool>)>;
pub async fn workspace_heads(
    conn: &mut PgConnection,
    workspace: Uuid,
) -> Result<Heads, sqlx::Error> {
    let mut heads: Heads = sqlx::query_as(
        "SELECT s.id,s.layer,s.revision,s.local_only FROM guardrail_rule_sets s JOIN workspaces w ON w.id=$1
         WHERE (s.layer='type_default' AND s.kind=w.kind) OR s.workspace_id=$1",
    )
    .bind(workspace)
    .fetch_all(&mut *conn)
    .await?;
    heads.sort();
    Ok(heads)
}

/// The layers of `heads`, with their rules (one batched query; within
/// the snapshot [`workspace_layers`] holds).
async fn layers_of(
    conn: &mut PgConnection,
    heads: Heads,
) -> Result<Result<Layers, Unreadable>, sqlx::Error> {
    if heads.is_empty() {
        return Ok(Ok((None, None)));
    }
    let mut parsed_heads = Vec::with_capacity(heads.len());
    let mut set_ids = Vec::with_capacity(heads.len());
    for (id, layer, revision, local_only) in heads {
        let Some(layer) = Layer::parse(&layer) else {
            return Ok(Err(Unreadable));
        };
        set_ids.push(id);
        parsed_heads.push((id, layer, revision, local_only));
    }
    let rows: Vec<BatchedRuleRow> = sqlx::query_as(&format!(
        "SELECT rule_set_id,{RULE_COLUMNS} FROM guardrail_rules WHERE rule_set_id=ANY($1) ORDER BY rule_set_id,position"
    ))
    .bind(&set_ids)
    .fetch_all(&mut *conn)
    .await?;
    let mut rules_by_set: std::collections::HashMap<Uuid, Vec<StoredRule>> =
        std::collections::HashMap::with_capacity(parsed_heads.len());
    for row in rows {
        let decoded = match decode(row.rule) {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        rules_by_set
            .entry(row.rule_set_id)
            .or_default()
            .push(decoded);
    }
    let mut sets: Vec<RuleSet> = parsed_heads
        .into_iter()
        .map(|(id, layer, revision, local_only)| RuleSet {
            id,
            layer,
            revision,
            local_only,
            rules: rules_by_set.remove(&id).unwrap_or_default(),
        })
        .collect();
    let take = |sets: &mut Vec<RuleSet>, layer: Layer| {
        sets.iter()
            .position(|s| s.layer == layer)
            .map(|i| sets.swap_remove(i))
    };
    let local = take(&mut sets, Layer::WorkspaceLocal);
    let over = take(&mut sets, Layer::WorkspaceOverride);
    let default = take(&mut sets, Layer::TypeDefault);
    Ok(Ok((over.or(default), local)))
}

/// Tests: pause a workspace's snapshot read between its heads and its rules.
#[cfg(test)]
pub mod tests_pause {
    use std::collections::HashMap;
    use std::sync::{Arc, LazyLock, Mutex};
    use tokio::sync::Notify;
    use uuid::Uuid;
    type Pause = (Arc<Notify>, Arc<Notify>);
    static PAUSES: LazyLock<Mutex<HashMap<Uuid, Pause>>> = LazyLock::new(Default::default);
    /// The next snapshot of `workspace` notifies `reached` after its heads,
    /// then waits for `resume`.
    pub fn arm(workspace: Uuid) -> Pause {
        let pause = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        PAUSES.lock().unwrap().insert(workspace, pause.clone());
        pause
    }
    pub(super) async fn between_reads(workspace: Uuid) {
        let pause = PAUSES.lock().unwrap().remove(&workspace);
        if let Some((reached, resume)) = pause {
            reached.notify_one();
            resume.notified().await;
        }
    }
}
