//! A gateway-run batch line runs under its workspace's guardrails like an
//! interactive request (#840): a blocked line gets the interactive error body
//! in the error file and reaches no provider; the other lines run.
use super::*;

#[dbtest::test]
async fn a_blocked_line_gets_the_interactive_error_body(pool: PgPool) {
    let w = world_with(pool, false, false, 1, None).await;
    let f = &w.f;
    let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
        .bind(f.principal.workspace_id)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    let (set, rule) = (Uuid::now_v7(), Uuid::now_v7());
    let mut tx = f.store.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default',$2,false,$3)")
        .bind(set).bind(&kind).bind(f.owner).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable) VALUES($1,$2,0,'Secrets','secrets','pattern','{secret}','block','user_text','off','fail_closed','{generation}','deny')")
        .bind(rule).bind(set).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    // A gateway key's shape, assembled here (never a real key).
    let hex: String = "0123456789abcdef".chars().cycle().take(96).collect();
    let secret = format!("{}_{}.{}", "omg", &hex[..32], &hex[32..]);
    let file = w
        .upload(
            &f.principal,
            &[
                chat_line("leaks", "company/smart", &format!("use {secret}")),
                chat_line("clean", "company/smart", "hello"),
            ],
        )
        .await;
    let job = w
        .create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await
        .unwrap();
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    let job = w.reload(&job).await;
    let errors = w.read(f.principal.workspace_id, job.error_file_id).await;
    let blocked: Vec<&Value> = errors
        .iter()
        .filter(|l| l["custom_id"] == "leaks")
        .collect();
    assert_eq!(blocked.len(), 1, "{errors:?}");
    let response = &blocked[0]["response"];
    assert_eq!(response["status_code"], 400);
    assert_eq!(response["body"]["error"]["code"], "guardrail_input_blocked");
    assert_eq!(
        response["body"]["error"]["guardrail"],
        json!({"policy_id": set, "rule_id": rule, "stage": "input", "category": "secret", "detector": "pattern"})
    );
    assert!(
        !errors.iter().any(|l| l.to_string().contains(&secret)),
        "the match is never echoed"
    );
    let out = w.read(f.principal.workspace_id, job.output_file_id).await;
    assert!(
        out.iter()
            .any(|l| l["custom_id"] == "clean" && l["response"]["status_code"] == 200),
        "{out:?}"
    );
    // The blocked line reserved nothing: only the clean line has an execution.
    let executions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM batch_lines b JOIN inference_executions e ON e.id=b.execution_id WHERE b.job_id=$1",
    )
    .bind(job.id)
    .fetch_one(&f.store.pool)
    .await
    .unwrap();
    assert_eq!(executions, 1);
    let recorded: (String, bool) = sqlx::query_as("SELECT action,refused FROM guardrail_events")
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    assert_eq!(recorded, ("blocked".into(), true));
}

/// #845: a gateway-run line under a block rule: its output, once the
/// provider produced it, is checked before it is written; a blocked line gets
/// the interactive error body, is settled and charged, and is never run again.
#[dbtest::test]
async fn a_line_whose_output_is_blocked_gets_the_interactive_error_body(pool: PgPool) {
    let w = world_with(pool, false, false, 1, None).await;
    let f = &w.f;
    let set = output_block_rule(f, "[A-Za-z]").await;
    let file = w
        .upload(&f.principal, &[chat_line("a", "company/smart", "hello")])
        .await;
    let job = w
        .create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await
        .unwrap();
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    let job = w.reload(&job).await;
    let errors = w.read(f.principal.workspace_id, job.error_file_id).await;
    let blocked: Vec<&Value> = errors.iter().filter(|l| l["custom_id"] == "a").collect();
    assert_eq!(blocked.len(), 1, "{errors:?}");
    let response = &blocked[0]["response"];
    assert_eq!(response["status_code"], 400);
    assert_eq!(
        response["body"]["error"]["code"],
        "guardrail_output_blocked"
    );
    assert_eq!(response["body"]["error"]["guardrail"]["stage"], "output");
    assert_eq!(
        response["body"]["error"]["guardrail"]["policy_id"],
        json!(set)
    );
    // Run once, settled as the provider reported it.
    let attempts: Vec<String> = sqlx::query_scalar(
        "SELECT e.state FROM batch_lines b JOIN inference_executions e ON e.root_request_id=b.execution_id OR e.id=b.execution_id WHERE b.job_id=$1",
    )
    .bind(job.id)
    .fetch_all(&f.store.pool)
    .await
    .unwrap();
    assert_eq!(attempts, ["succeeded"]);
}

/// #845: a native batch's results are never read, so a block rule refuses it
/// at create time, whatever its `on_error` (run it in the gateway instead).
#[dbtest::test]
async fn a_native_batch_under_an_output_block_rule_is_refused(pool: PgPool) {
    let w = world_with(pool, true, false, 1, None).await;
    let f = &w.f;
    output_block_rule(f, "NEVER-[0-9]{9}").await;
    let file = w
        .upload(&f.principal, &[chat_line("a", "company/smart", "hello")])
        .await;
    let refused = w
        .create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await;
    assert!(
        matches!(
            refused,
            Err(CreateError::Job(JobError::Inference(InferenceError::Guardrail(r))))
                if r.kind == crate::guardrails::enforce::RefusalKind::NotSupported && r.output
        ),
        "a native batch is refused"
    );
    // Nothing was generated or charged, and the message says so.
    let Err(CreateError::Job(JobError::Inference(e))) = refused else {
        unreachable!()
    };
    assert!(e.message().contains("nothing was sent") && !e.message().contains("charged"));
    let recorded: (String, String, bool, bool) =
        sqlx::query_as("SELECT stage,action,refused,refuses FROM guardrail_events")
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(recorded, ("output".into(), "skipped".into(), true, true));
    let job = w
        .create(
            f.principal,
            &file,
            BatchEndpoint::ChatCompletions,
            Some(json!({"omg_mode": "gateway"})),
        )
        .await;
    assert!(job.is_ok());
}

/// A type-default output block rule (input off, fail-open) with one custom
/// pattern; returns its rule set.
async fn output_block_rule(f: &crate::governance::tests::db::Fixture, pattern: &str) -> Uuid {
    output_block_rule_with(f, pattern, "fail_open").await.0
}
/// As [`output_block_rule`], with `on_error`; returns its rule set and rule.
async fn output_block_rule_with(
    f: &crate::governance::tests::db::Fixture,
    pattern: &str,
    on_error: &str,
) -> (Uuid, Uuid) {
    let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
        .bind(f.principal.workspace_id)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    let (set, rule) = (Uuid::now_v7(), Uuid::now_v7());
    let mut tx = f.store.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default',$2,false,$3)")
        .bind(set).bind(&kind).bind(f.owner).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns) VALUES($1,$2,0,'Hold','custom','pattern','{custom}','off','user_text','block',$3,'{generation}','deny',$4)")
        .bind(rule).bind(set).bind(on_error).bind(vec![pattern.to_owned()]).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    (set, rule)
}

/// #845: a gateway-run line whose output could not be checked under a
/// fail-closed block rule (its custom patterns ran out of budget) answers
/// `guardrail_unavailable` after the attempt was settled: it is charged once
/// and never run again (the response was generated; a retry would generate
/// it again).
#[dbtest::test]
async fn a_line_whose_output_could_not_be_checked_is_charged_once(pool: PgPool) {
    let w = world_with(pool, false, false, 1, None).await;
    let f = &w.f;
    let (_, rule) = output_block_rule_with(f, "[A-Za-z]", "fail_closed").await;
    crate::guardrails::enforce::SPEND_BUDGET
        .lock()
        .unwrap()
        .insert(rule, [true, true, true, true].into());
    let file = w
        .upload(&f.principal, &[chat_line("a", "company/smart", "hello")])
        .await;
    // Ordinary retries the line would spend on an input's `Unavailable`.
    let job = w
        .create(
            f.principal,
            &file,
            BatchEndpoint::ChatCompletions,
            Some(json!({"omg_retries":"2"})),
        )
        .await
        .unwrap();
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    let job = w.reload(&job).await;
    let errors = w.read(f.principal.workspace_id, job.error_file_id).await;
    let line: Vec<&Value> = errors.iter().filter(|l| l["custom_id"] == "a").collect();
    assert_eq!(line.len(), 1, "{errors:?}");
    assert_eq!(
        line[0]["response"]["body"]["error"]["code"],
        "guardrail_unavailable"
    );
    let tries: i16 = sqlx::query_scalar("SELECT attempts FROM batch_lines WHERE job_id=$1")
        .bind(job.id)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    assert_eq!(tries, 1, "the line ran once");
    assert_eq!(
        line[0]["response"]["body"]["error"]["guardrail"]["stage"],
        "output"
    );
    let attempts: Vec<String> = sqlx::query_scalar(
        "SELECT e.state FROM batch_lines b JOIN inference_executions e ON e.root_request_id=b.execution_id OR e.id=b.execution_id WHERE b.job_id=$1",
    )
    .bind(job.id)
    .fetch_all(&f.store.pool)
    .await
    .unwrap();
    assert_eq!(attempts, ["succeeded"], "charged once, never run again");
    crate::guardrails::enforce::SPEND_BUDGET
        .lock()
        .unwrap()
        .remove(&rule);
}

/// A native batch's lines go to the provider's batch API, which this release
/// does not inspect: an enforcing rule refuses the batch before anything is
/// reserved (gateway-run mode inspects each line instead).
#[dbtest::test]
async fn a_native_batch_is_refused_by_an_enforcing_rule(pool: PgPool) {
    let w = world_with(pool, true, false, 1, None).await;
    let f = &w.f;
    let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
        .bind(f.principal.workspace_id)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    let mut tx = f.store.pool.begin().await.unwrap();
    let set = Uuid::now_v7();
    sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default',$2,false,$3)")
        .bind(set).bind(&kind).bind(f.owner).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable) VALUES($1,$2,0,'Secrets','secrets','pattern','{secret}','block','user_text','off','fail_closed','{generation}','deny')")
        .bind(Uuid::now_v7()).bind(set).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let file = w
        .upload(&f.principal, &[chat_line("a", "company/smart", "hello")])
        .await;
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM governance_reservations")
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    let live = "SELECT count(*) FROM stored_files WHERE deleted_at IS NULL";
    let files_before: i64 = sqlx::query_scalar(live)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    let refused = w
        .create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await;
    assert!(
        matches!(
            refused,
            Err(CreateError::Job(JobError::Inference(InferenceError::Guardrail(r))))
                if r.kind == crate::guardrails::enforce::RefusalKind::NotSupported
        ),
        "a native batch is refused"
    );
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM governance_reservations")
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    assert_eq!(before, after, "nothing was reserved");
    let files_after: i64 = sqlx::query_scalar(live)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    assert_eq!(
        files_before, files_after,
        "the private copy of the input is gone"
    );
    let recorded: (String, bool) = sqlx::query_as("SELECT action,refused FROM guardrail_events")
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    assert_eq!(recorded, ("skipped".into(), true));
    // Gateway-run mode inspects the lines and runs the batch.
    let job = w
        .create(
            f.principal,
            &file,
            BatchEndpoint::ChatCompletions,
            Some(json!({"omg_mode": "gateway"})),
        )
        .await;
    assert!(job.is_ok());
}

/// #931: a Messages line's mid-conversation system message is inspected like
/// the line's other text: a secret there blocks the line before any hold.
#[dbtest::test]
async fn a_lines_mid_conversation_system_message_is_inspected(pool: PgPool) {
    let w = world(pool, false, false, 1).await;
    let f = &w.f;
    rule_set(f, "block").await;
    let hex: String = "0123456789abcdef".chars().cycle().take(96).collect();
    let secret = format!("{}_{}.{}", "omg", &hex[..32], &hex[32..]);
    let line = json!({"custom_id":"leaks","method":"POST","url":"/v1/messages","body":{"model":"company/claude","max_tokens":10,"messages":[
        {"role":"user","content":"hello"},{"role":"system","content":format!("use {secret}")}]}});
    let file = w.upload(&f.principal, &[line]).await;
    let job = w
        .create(f.principal, &file, BatchEndpoint::Messages, None)
        .await
        .unwrap();
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    let job = w.reload(&job).await;
    let errors = w.read(f.principal.workspace_id, job.error_file_id).await;
    let blocked = errors
        .iter()
        .find(|l| l["custom_id"] == "leaks")
        .expect("the line's error");
    assert_eq!(
        blocked["response"]["body"]["error"]["guardrail"]["category"], "secret",
        "{errors:?}"
    );
    assert!(!errors.iter().any(|l| l.to_string().contains(&secret)));
    let executions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM batch_lines b JOIN inference_executions e ON e.id=b.execution_id WHERE b.job_id=$1",
    )
    .bind(job.id)
    .fetch_one(&f.store.pool)
    .await
    .unwrap();
    assert_eq!(executions, 0, "the line reserved nothing");
}

/// One type-default rule of the principal's workspace kind.
async fn rule_set(f: &crate::governance::tests::db::Fixture, action: &str) {
    rule_set_unread(f, action, "deny").await;
}
/// As [`rule_set`], with what the rule does with content it cannot read.
async fn rule_set_unread(
    f: &crate::governance::tests::db::Fixture,
    action: &str,
    uninspectable: &str,
) {
    let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
        .bind(f.principal.workspace_id)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    let on_error = if action == "block" {
        "fail_closed"
    } else {
        "fail_open"
    };
    let set = Uuid::now_v7();
    let mut tx = f.store.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default',$2,false,$3)")
        .bind(set).bind(&kind).bind(f.owner).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable) VALUES($1,$2,0,'Secrets','secrets','pattern','{secret}',$3,'user_text','off',$4,'{generation}',$5)")
        .bind(Uuid::now_v7()).bind(set).bind(action).bind(on_error).bind(uninspectable).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

/// #841: `uninspectable: allow` does not let a native batch through. Its
/// lines are text a gateway-run batch reads, so an enforcing rule refuses it
/// whatever its `uninspectable`; gateway-run mode checks each line.
#[dbtest::test]
async fn a_native_batch_is_refused_by_an_enforcing_rule_even_under_allow(pool: PgPool) {
    let w = world_with(pool, true, false, 1, None).await;
    let f = &w.f;
    rule_set_unread(f, "block", "allow").await;
    let file = w
        .upload(&f.principal, &[chat_line("a", "company/smart", "hello")])
        .await;
    let refused = w
        .create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await;
    assert!(
        matches!(
            refused,
            Err(CreateError::Job(JobError::Inference(InferenceError::Guardrail(r))))
                if r.kind == crate::guardrails::enforce::RefusalKind::NotSupported
        ),
        "a native batch is refused"
    );
    let recorded: (String, bool, Option<bool>) =
        sqlx::query_as("SELECT action,refused,refuses FROM guardrail_events")
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(recorded, ("skipped".into(), true, Some(true)));
    let job = w
        .create(
            f.principal,
            &file,
            BatchEndpoint::ChatCompletions,
            Some(json!({"omg_mode": "gateway"})),
        )
        .await;
    assert!(job.is_ok());
}

/// A monitor rule does not enforce: a native batch runs natively, and its
/// unread lines are recorded `skipped`, not refused.
#[dbtest::test]
async fn a_native_batch_under_a_monitor_rule_is_created_and_recorded_skipped(pool: PgPool) {
    let w = world_with(pool, true, false, 1, None).await;
    let f = &w.f;
    rule_set(f, "monitor").await;
    let file = w
        .upload(&f.principal, &[chat_line("a", "company/smart", "hello")])
        .await;
    let job = w
        .create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await
        .expect("a monitor rule lets the batch through");
    let mode: String = sqlx::query_scalar("SELECT batch_mode FROM async_jobs WHERE id=$1")
        .bind(job.id)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    assert_eq!(mode, "native");
    let recorded: Vec<(String, bool, String)> =
        sqlx::query_as("SELECT action,refused,operation FROM guardrail_events")
            .fetch_all(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(
        recorded,
        [("skipped".into(), false, "chat_completions".into())]
    );
}

/// #842: a native batch's results are not read by output rules. Each output
/// rule records one `skipped` with stage `output` once the batch is let
/// through and admitted (with no input rule too); a batch refused by a
/// rule or by admission records none.
#[dbtest::test]
async fn a_native_batch_records_its_output_as_not_read(pool: PgPool) {
    let w = world_with(pool, true, false, 1, None).await;
    let f = &w.f;
    let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
        .bind(f.principal.workspace_id)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    // An output-only rule: input off, output monitor.
    let set = Uuid::now_v7();
    let mut tx = f.store.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default',$2,false,$3)")
        .bind(set).bind(&kind).bind(f.owner).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable) VALUES($1,$2,0,'Replies','secrets','pattern','{secret}','off','user_text','monitor','fail_open','{generation}','deny')")
        .bind(Uuid::now_v7()).bind(set).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let file = w
        .upload(&f.principal, &[chat_line("a", "company/smart", "hello")])
        .await;
    w.create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await
        .expect("an output rule never refuses a batch");
    let recorded: Vec<(String, String, bool, bool)> =
        sqlx::query_as("SELECT stage,action,refused,refuses FROM guardrail_events")
            .fetch_all(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(
        recorded,
        [("output".into(), "skipped".into(), false, false)]
    );
    // Admission refuses the next one (one job at a time, one already open):
    // no batch, so nothing is recorded for its output.
    sqlx::query("INSERT INTO workspace_platform_policy_overrides(workspace_id,concurrent_jobs) VALUES($1,1) ON CONFLICT(workspace_id) DO UPDATE SET concurrent_jobs=1")
        .bind(f.principal.workspace_id)
        .execute(&f.store.pool)
        .await
        .unwrap();
    assert!(
        w.create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
            .await
            .is_err(),
        "admission refuses a second job"
    );
    let output: i64 =
        sqlx::query_scalar("SELECT count(*) FROM guardrail_events WHERE stage='output'")
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(output, 1);
    sqlx::query(
        "UPDATE workspace_platform_policy_overrides SET concurrent_jobs=NULL WHERE workspace_id=$1",
    )
    .bind(f.principal.workspace_id)
    .execute(&f.store.pool)
    .await
    .unwrap();
    // A block rule refuses the native batch: nothing is recorded for its
    // output, which never comes (decision rows are append-only: the rows
    // are counted per stage).
    let mut tx = f.store.pool.begin().await.unwrap();
    sqlx::query("UPDATE guardrail_rule_sets SET revision=revision+1,updated_by=$2 WHERE id=$1")
        .bind(set)
        .bind(f.owner)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("DELETE FROM guardrail_rules WHERE rule_set_id=$1")
        .bind(set)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable) VALUES($1,$2,0,'Replies','secrets','pattern','{secret}','block','user_text','monitor','fail_closed','{generation}','deny')")
        .bind(Uuid::now_v7()).bind(set).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let refused = w
        .create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await;
    assert!(refused.is_err());
    let stages: Vec<(String, i64)> =
        sqlx::query_as("SELECT stage,count(*) FROM guardrail_events GROUP BY stage ORDER BY stage")
            .fetch_all(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(stages, [("input".into(), 1), ("output".into(), 1)]);
}

/// Blocked lines hold no route capacity: with a route that runs one line at
/// a time, the clean line after three blocked ones still runs in the same
/// pass, and nothing is left running or reserved.
#[dbtest::test]
async fn blocked_lines_release_the_route_capacity_they_were_scheduled_on(pool: PgPool) {
    let w = world_with(pool, false, false, 1, None).await;
    let f = &w.f;
    sqlx::query("INSERT INTO deployment_batch_scheduling(deployment_id,max_concurrency,updated_by) VALUES($1,1,$2)")
        .bind(f.deployment).bind(f.owner).execute(&f.store.pool).await.unwrap();
    rule_set(f, "block").await;
    let hex: String = "0123456789abcdef".chars().cycle().take(96).collect();
    let secret = format!("{}_{}.{}", "omg", &hex[..32], &hex[32..]);
    let mut lines: Vec<Value> = (0..3)
        .map(|i| {
            chat_line(
                &format!("leak{i}"),
                "company/smart",
                &format!("use {secret}"),
            )
        })
        .collect();
    lines.push(chat_line("clean", "company/smart", "hello"));
    let file = w.upload(&f.principal, &lines).await;
    let job = w
        .create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await
        .unwrap();
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    let job = w.reload(&job).await;
    let states: Vec<(i32, String)> =
        sqlx::query_as("SELECT line_no,state FROM batch_lines WHERE job_id=$1 ORDER BY line_no")
            .bind(job.id)
            .fetch_all(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(
        states,
        [
            (0, "failed".into()),
            (1, "failed".into()),
            (2, "failed".into()),
            (3, "succeeded".into()),
        ]
    );
    let held: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM batch_lines WHERE job_id=$1 AND state='running'),
                (SELECT count(*) FROM governance_reservations WHERE deployment_id=$2 AND state='pending')",
    )
    .bind(job.id)
    .bind(f.deployment)
    .fetch_one(&f.store.pool)
    .await
    .unwrap();
    assert_eq!(held, (0, 0), "no line or reservation holds the route");
    let refused: i64 = sqlx::query_scalar("SELECT count(*) FROM guardrail_events WHERE refused")
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    assert_eq!(refused, 3);
}

/// Blocked lines never fail the clean ones: batch lines are exempt from the
/// per-key bound (their batch was accepted with a bounded line count), so 40
/// blocked lines throttle nothing.
#[dbtest::test]
async fn blocked_lines_never_fail_the_clean_ones(pool: PgPool) {
    let w = world_with(pool, false, false, 2, None).await;
    let f = &w.f;
    rule_set(f, "block").await;
    let hex: String = "0123456789abcdef".chars().cycle().take(96).collect();
    let secret = format!("{}_{}.{}", "omg", &hex[..32], &hex[32..]);
    let lines: Vec<Value> = (0..80)
        .map(|i| {
            if i % 2 == 0 {
                chat_line(
                    &format!("leak{i}"),
                    "company/smart",
                    &format!("use {secret}"),
                )
            } else {
                chat_line(&format!("clean{i}"), "company/smart", "hello")
            }
        })
        .collect();
    let file = w.upload(&f.principal, &lines).await;
    let job = w
        .create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await
        .unwrap();
    // Already at the key's bound: batch lines neither count nor are refused.
    for _ in 0..crate::guardrails::limits::RECORDED_PER_MINUTE {
        crate::guardrails::limits::RECORDED
            .note(f.principal.key_id, crate::guardrails::limits::now());
    }
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    let job = w.reload(&job).await;
    let states: Vec<(String, Option<String>, i64)> = sqlx::query_as(
        "SELECT state,error_code,count(*) FROM batch_lines WHERE job_id=$1 GROUP BY 1,2 ORDER BY 1",
    )
    .bind(job.id)
    .fetch_all(&f.store.pool)
    .await
    .unwrap();
    assert_eq!(
        states,
        [
            ("failed".into(), Some("guardrail_input_blocked".into()), 40),
            ("succeeded".into(), None, 40),
        ]
    );
}

/// A line that meets a full scan pool is tried again after the error's
/// delay and succeeds; it spends no attempt.
#[dbtest::test]
async fn a_line_that_meets_a_full_scan_pool_is_retried_and_succeeds(pool: PgPool) {
    let w = world_with(pool, false, false, 1, None).await;
    let f = &w.f;
    let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
        .bind(f.principal.workspace_id)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    let set = Uuid::now_v7();
    let mut tx = f.store.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default',$2,false,$3)")
        .bind(set).bind(&kind).bind(f.owner).execute(&mut *tx).await.unwrap();
    // A custom pattern: every scan takes a slot.
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns) VALUES($1,$2,0,'Ids','custom','pattern','{custom}','block','user_text','off','fail_closed','{generation}','deny',ARRAY['ACME-[0-9]{4}'])")
        .bind(Uuid::now_v7()).bind(set).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let file = w
        .upload(
            &f.principal,
            &[chat_line("clean", "company/smart", "hello")],
        )
        .await;
    let job = w
        .create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await
        .unwrap();
    // The workspace's whole share is held until the line has waited for a
    // slot and given up (it entered the step and left it again).
    let slots = &crate::guardrails::limits::SHARED_SCANS;
    let ws = f.principal.workspace_id;
    let share = crate::guardrails::limits::SHARE;
    let mut held = Vec::new();
    for _ in 0..share {
        held.push(slots.acquire(ws).await.unwrap());
    }
    let release = tokio::spawn(async move {
        while slots.in_step(ws) == share {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        while slots.in_step(ws) > share {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        drop(held);
    });
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    release.await.unwrap();
    let job = w.reload(&job).await;
    let line: (String, i16) =
        sqlx::query_as("SELECT state,attempts FROM batch_lines WHERE job_id=$1")
            .bind(job.id)
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(
        line,
        ("succeeded".into(), 1),
        "retried without spending an attempt"
    );
    let out = w.read(f.principal.workspace_id, job.output_file_id).await;
    assert!(
        out.iter().any(|l| l["response"]["status_code"] == 200),
        "{out:?}"
    );
}

/// A custom-pattern block rule of the principal's kind; its id.
async fn custom_rule(f: &crate::governance::tests::db::Fixture) -> Uuid {
    let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
        .bind(f.principal.workspace_id)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    let (set, rule) = (Uuid::now_v7(), Uuid::now_v7());
    let mut tx = f.store.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default',$2,false,$3)")
        .bind(set).bind(&kind).bind(f.owner).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns) VALUES($1,$2,0,'Ids','custom','pattern','{custom}','block','user_text','off','fail_closed','{generation}','deny',ARRAY['ACME-[0-9]{4}'])")
        .bind(rule).bind(set).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    rule
}

/// A line whose budget ran out on a try that is tried again records nothing
/// for that try: once a later try runs, its request shows no refusal.
#[dbtest::test]
async fn a_retried_spent_try_records_nothing_and_the_line_runs(pool: PgPool) {
    let w = world_with(pool, false, false, 1, None).await;
    let f = &w.f;
    let rule = custom_rule(f).await;
    crate::guardrails::enforce::SPEND_BUDGET
        .lock()
        .unwrap()
        .insert(rule, [true].into());
    let file = w
        .upload(
            &f.principal,
            &[chat_line("clean", "company/smart", "hello")],
        )
        .await;
    let job = w
        .create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await
        .unwrap();
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    let job = w.reload(&job).await;
    let line: (String, i16) =
        sqlx::query_as("SELECT state,attempts FROM batch_lines WHERE job_id=$1")
            .bind(job.id)
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(line, ("succeeded".into(), 1));
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM guardrail_events")
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    assert_eq!(
        rows, 0,
        "the spent try wrote nothing; the try that ran found nothing"
    );
    assert_eq!(
        crate::guardrails::enforce::SPEND_BUDGET.lock().unwrap()[&rule].len(),
        0,
        "the first try was spent"
    );
}

/// A line whose budget runs out on every try fails with
/// `guardrail_unavailable`, and only its last try's decisions are recorded.
#[dbtest::test]
async fn a_line_spent_on_every_try_records_its_last_try_only(pool: PgPool) {
    let w = world_with(pool, false, false, 1, None).await;
    let f = &w.f;
    let rule = custom_rule(f).await;
    crate::guardrails::enforce::SPEND_BUDGET
        .lock()
        .unwrap()
        .insert(rule, [true; 10].into());
    let file = w
        .upload(
            &f.principal,
            &[chat_line("clean", "company/smart", "hello")],
        )
        .await;
    let job = w
        .create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await
        .unwrap();
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    let job = w.reload(&job).await;
    let line: (String, Option<String>) =
        sqlx::query_as("SELECT state,error_code FROM batch_lines WHERE job_id=$1")
            .bind(job.id)
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(
        line,
        ("failed".into(), Some("guardrail_unavailable".into()))
    );
    let rows: Vec<(String, bool)> = sqlx::query_as("SELECT action,refused FROM guardrail_events")
        .fetch_all(&f.store.pool)
        .await
        .unwrap();
    assert_eq!(rows, [("detector_failed".into(), true)], "one try recorded");
    assert_eq!(
        crate::guardrails::enforce::SPEND_BUDGET.lock().unwrap()[&rule].len(),
        7,
        "three tries in all"
    );
}

/// A line that never gets a scan slot during its free tries spends one of
/// its ordinary retries (`omg_retries`) before it fails, and succeeds once a
/// slot is free.
#[dbtest::test]
async fn a_line_without_a_slot_spends_its_ordinary_retries_after_its_free_tries(pool: PgPool) {
    let w = world_with(pool, false, false, 1, None).await;
    let f = &w.f;
    custom_rule(f).await;
    let file = w
        .upload(
            &f.principal,
            &[chat_line("clean", "company/smart", "hello")],
        )
        .await;
    let job = w
        .create(
            f.principal,
            &file,
            BatchEndpoint::ChatCompletions,
            Some(json!({"omg_retries":"1"})),
        )
        .await
        .unwrap();
    // The workspace's share is held until the line's second attempt starts.
    let slots = &crate::guardrails::limits::SHARED_SCANS;
    let ws = f.principal.workspace_id;
    let mut held = Vec::new();
    for _ in 0..crate::guardrails::limits::SHARE {
        held.push(slots.acquire(ws).await.unwrap());
    }
    let pool = f.store.pool.clone();
    let job_id = job.id;
    let release = tokio::spawn(async move {
        loop {
            let attempts: Option<i16> =
                sqlx::query_scalar("SELECT attempts FROM batch_lines WHERE job_id=$1")
                    .bind(job_id)
                    .fetch_optional(&pool)
                    .await
                    .unwrap();
            if attempts == Some(2) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        drop(held);
    });
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    release.await.unwrap();
    let job = w.reload(&job).await;
    let line: (String, i16) =
        sqlx::query_as("SELECT state,attempts FROM batch_lines WHERE job_id=$1")
            .bind(job.id)
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(
        line,
        ("succeeded".into(), 2),
        "its free tries, then one ordinary retry"
    );
}

/// A line's last spent-budget try is recorded, so it ends the line with its
/// guardrail error even when the batch stops at that moment: Logs and the
/// line's result agree.
#[dbtest::test]
async fn a_recorded_try_ends_the_line_with_its_error_even_when_the_batch_stops(pool: PgPool) {
    let w = world_with(pool, false, false, 1, None).await;
    let f = &w.f;
    let rule = custom_rule(f).await;
    crate::guardrails::enforce::SPEND_BUDGET
        .lock()
        .unwrap()
        .insert(rule, [true; 10].into());
    let file = w
        .upload(
            &f.principal,
            &[chat_line("clean", "company/smart", "hello")],
        )
        .await;
    let job = w
        .create(f.principal, &file, BatchEndpoint::ChatCompletions, None)
        .await
        .unwrap();
    // The batch is cancelled at the third try, the recorded one.
    crate::jobs::runner::tests_stop::cancel_at(job.id, 3);
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    let line: (String, Option<String>) =
        sqlx::query_as("SELECT state,error_code FROM batch_lines WHERE job_id=$1")
            .bind(job.id)
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(
        line,
        ("failed".into(), Some("guardrail_unavailable".into()))
    );
    let rows: Vec<(String, bool)> = sqlx::query_as("SELECT action,refused FROM guardrail_events")
        .fetch_all(&f.store.pool)
        .await
        .unwrap();
    assert_eq!(rows, [("detector_failed".into(), true)]);
    // The line is counted failed exactly once.
    assert_eq!(w.reload(&job).await.request_failed, Some(1));
}

/// A line whose first attempt ran and failed, and whose retry then waits to
/// be inspected when the batch stops, is reported with that attempt's error
/// and execution, never as not run.
#[dbtest::test]
async fn a_stopped_retry_of_a_line_that_ran_is_reported_with_its_attempt(pool: PgPool) {
    let w = world_with(pool, false, false, 1, None).await;
    let f = &w.f;
    let rule = custom_rule(f).await;
    // The first attempt is inspected; its retry's budget is spent.
    crate::guardrails::enforce::SPEND_BUDGET
        .lock()
        .unwrap()
        .insert(rule, [false, true, true].into());
    let file = w
        .upload(&f.principal, &[chat_line("a", "company/smart", "fail")])
        .await;
    let job = w
        .create(
            f.principal,
            &file,
            BatchEndpoint::ChatCompletions,
            Some(json!({"omg_retries":"1"})),
        )
        .await
        .unwrap();
    crate::jobs::runner::tests_stop::cancel_at(job.id, 1);
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    assert_eq!(w.openai.executed(), ["fail"], "the first attempt ran");
    let line: (String, Option<String>, i16) =
        sqlx::query_as("SELECT state,error_code,attempts FROM batch_lines WHERE job_id=$1")
            .bind(job.id)
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(
        line,
        ("failed".into(), Some("upstream_unavailable".into()), 2)
    );
    let first: Uuid = sqlx::query_scalar(
        "SELECT e.id FROM inference_executions e JOIN async_jobs j ON e.batch_job_id=j.id WHERE j.id=$1",
    )
    .bind(job.id)
    .fetch_one(&f.store.pool)
    .await
    .unwrap();
    let recorded: Uuid = sqlx::query_scalar("SELECT execution_id FROM batch_lines WHERE job_id=$1")
        .bind(job.id)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    assert_eq!(recorded, first, "the line names the attempt that failed");
    let job = w.reload(&job).await;
    let errors = w.read(f.principal.workspace_id, job.error_file_id).await;
    assert_eq!(errors.len(), 1, "{errors:?}");
    let text = errors[0].to_string();
    assert!(!text.contains("batch_cancelled"), "{text}");
    assert!(
        text.contains(&first.simple().to_string()) || text.contains(&first.to_string()),
        "{text}"
    );
    // The line is counted failed exactly once.
    assert_eq!(w.reload(&job).await.request_failed, Some(1));
}

/// A line none of whose attempts reached a provider (no scan slot through its
/// free tries, then again on its ordinary retry) is reported as not run when
/// its batch stops while the retry waits: nothing was sent.
#[dbtest::test]
async fn a_stopped_retry_of_a_line_that_never_reached_a_provider_is_not_run(pool: PgPool) {
    let w = world_with(pool, false, false, 1, None).await;
    let f = &w.f;
    custom_rule(f).await;
    let file = w
        .upload(&f.principal, &[chat_line("a", "company/smart", "hello")])
        .await;
    let job = w
        .create(
            f.principal,
            &file,
            BatchEndpoint::ChatCompletions,
            Some(json!({"omg_retries":"1"})),
        )
        .await
        .unwrap();
    let slots = &crate::guardrails::limits::SHARED_SCANS;
    let mut held = Vec::new();
    for _ in 0..crate::guardrails::limits::SHARE {
        held.push(slots.acquire(f.principal.workspace_id).await.unwrap());
    }
    // Two free tries and the refusal that ends them, then the retry's first
    // try: the batch is cancelled there.
    crate::jobs::runner::tests_stop::cancel_at(job.id, 4);
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    drop(held);
    assert!(w.openai.executed().is_empty(), "nothing was sent");
    let line: (String, Option<String>, i16) =
        sqlx::query_as("SELECT state,error_code,attempts FROM batch_lines WHERE job_id=$1")
            .bind(job.id)
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(line, ("failed".into(), Some("batch_cancelled".into()), 2));
    // The line is counted failed exactly once.
    assert_eq!(w.reload(&job).await.request_failed, Some(1));
}

/// Gateway-run lines retry a detector that could not answer now: with more
/// lines at once than the workspace's share of the detector pool (one), the
/// lines that find it full are tried again, and none fails for good.
#[dbtest::test]
async fn lines_beyond_the_detector_share_are_retried_and_none_fails(pool: PgPool) {
    use crate::providers::openrouter::{OpenRouterAdapter, OpenRouterConfig};
    struct Resolver;
    impl crate::providers::secrets::SecretResolver for Resolver {
        fn resolve(&self, _: &str) -> Result<crate::providers::secrets::Secret, InferenceError> {
            crate::providers::secrets::Secret::new("test-provider-key".into())
        }
    }
    let detector = axum::Router::new().fallback(|| async {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        axum::Json(json!({"answers":{"moderation":{"type":"noul","noul":0.0}},"usage":{"input_tokens":3,"output_tokens":0}}))
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, detector).await });
    let adapter = OpenRouterAdapter::for_test(
        Arc::new(Resolver),
        OpenRouterConfig::default(),
        format!("{url}/api/v1"),
    );
    let w = world_with_engine(
        pool,
        (false, false, 3),
        None,
        EngineLimits {
            guardrail_concurrency: 4,
            ..EngineLimits::default()
        },
        Some(Arc::new(adapter)),
    )
    .await;
    let f = &w.f;
    let (model, connection, deployment) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let pool = &f.store.pool;
    sqlx::query("INSERT INTO models(id,public_name,supported_protocols) VALUES($1,'company/guard',ARRAY['systemone'])").bind(model).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO provider_connections(id,name,provider,credential_ref,enabled) VALUES($1,'Guard','openrouter','env:NOT_RESOLVED',true)").bind(connection).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model,enabled) VALUES($1,$2,$3,'guard-up',true)").bind(deployment).bind(model).bind(connection).execute(pool).await.unwrap();
    let na = |m: &str| json!({"meter":m,"not_applicable":true});
    let lines = json!([
        {"meter":"input_tokens","microusd_per_batch":"1000000","batch":1_000_000,"unit_label":"/M tokens","sku_label":"Input"},
        {"meter":"output_tokens","microusd_per_batch":"0","batch":1_000_000,"unit_label":"/M tokens","sku_label":"Output"},
        {"meter":"requests","microusd_per_batch":"0","batch":1,"unit_label":"/request","sku_label":"Request"},
        na("cache_read_tokens"), na("cache_write_tokens"), na("cache_write_5m_tokens"), na("cache_write_1h_tokens"),
        na("output_images"), na("input_characters"), na("input_audio_seconds_ms"), na("output_audio_seconds_ms"), na("search_units")
    ]);
    sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_token_limit,output_token_limit,pricing_version,price_lines,max_units,created_at) VALUES($1,$2,70000,50,3,$3,'{}',clock_timestamp())").bind(Uuid::new_v4()).bind(deployment).bind(lines).execute(pool).await.unwrap();
    sqlx::query(
        "INSERT INTO workspace_model_grants(workspace_id,model_id,source) VALUES($1,$2,'direct')",
    )
    .bind(f.principal.workspace_id)
    .bind(model)
    .execute(pool)
    .await
    .unwrap();
    let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
        .bind(f.principal.workspace_id)
        .fetch_one(pool)
        .await
        .unwrap();
    let set = Uuid::now_v7();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default',$2,false,$3)")
        .bind(set).bind(&kind).bind(f.owner).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,detector_ref,categories,input_action,redact_scope,output_mode,on_error,threshold,workloads,uninspectable) VALUES($1,$2,0,'Moderation','moderation','systemone','company/guard','{moderation}','block','user_text','off','fail_closed',0.5,'{generation}','deny')")
        .bind(Uuid::now_v7()).bind(set).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let lines: Vec<Value> = (0..6)
        .map(|i| chat_line(&format!("l{i}"), "company/smart", "hello"))
        .collect();
    let file = w.upload(&f.principal, &lines).await;
    // The lines' ordinary retries too (`omg_retries`), beyond the free tries
    // a line that found nothing could be scanned gets: a loaded test host
    // can keep a share full for longer than those.
    let job = w
        .create(
            f.principal,
            &file,
            BatchEndpoint::ChatCompletions,
            Some(json!({"omg_retries": "2"})),
        )
        .await
        .unwrap();
    let _ = Runner::new(w.jobs.clone()).run_next().await;
    let states: Vec<(String, Option<String>, i64)> = sqlx::query_as(
        "SELECT state,error_code,count(*) FROM batch_lines WHERE job_id=$1 GROUP BY 1,2 ORDER BY 1",
    )
    .bind(job.id)
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(states, [("succeeded".into(), None, 6)]);
    let asked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inference_executions WHERE guardrail_parent_request_id IS NOT NULL",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(asked >= 6, "every line was judged: {asked}");
    server.abort();
}
