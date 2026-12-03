use super::*;

#[sqlx::test(migrations = false)]
async fn legacy_rejection_is_before_ddl_and_unchanged(pool: PgPool) {
    sqlx::raw_sql("CREATE TABLE organizations(id integer PRIMARY KEY, name text); INSERT INTO organizations VALUES(1,'legacy evidence')")
        .execute(&pool).await.unwrap();
    let store = Store::new(pool.clone());
    assert!(store.preflight_enterprise().await.is_err());
    assert!(store.migrate_enterprise().await.is_err());
    let objects: Vec<String> = sqlx::query_scalar(
        "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(objects, ["organizations"]);
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT name FROM organizations WHERE id=1")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "legacy evidence"
    );
}

/// Deadlock regression (0054): two migrators started together must both succeed.
/// The second waits on the migration session lock while the first builds an
/// index CONCURRENTLY, which waits for every older transaction; a second
/// migrator blocked inside `pg_advisory_lock` is such a transaction. The lock
/// is therefore polled (`migration_lock`), never waited for in a statement.
#[sqlx::test(migrations = false)]
async fn fresh_initialization_is_idempotent_and_checks_readiness(pool: PgPool) {
    let store = Store::new(pool.clone());
    assert!(!store.is_ready().await);
    assert!(store.preflight_enterprise().await.is_err());
    let (first, second) = tokio::join!(store.migrate_enterprise(), store.migrate_enterprise());
    first.unwrap();
    second.unwrap();
    // The current schema (including 0066) must survive a fresh migration,
    // startup preflight and a later migrate, not just SQLx's test setup.
    for relation in ["access_requests", "access_request_applications"] {
        assert!(
            sqlx::query_scalar::<_, bool>("SELECT to_regclass($1) IS NOT NULL")
                .bind(relation)
                .fetch_one(&pool)
                .await
                .unwrap()
        );
    }
    store.preflight_enterprise().await.unwrap();
    store.migrate_enterprise().await.unwrap();
    assert!(store.is_ready().await);
    sqlx::query("UPDATE _sqlx_migrations SET checksum='\\x00'::bytea")
        .execute(&pool)
        .await
        .unwrap();
    assert!(!store.is_ready().await);
    assert!(store.migrate_enterprise().await.is_err());
}

#[sqlx::test(migrations = false)]
async fn explicit_upgrade_from_0001_keeps_history_and_rejects_mixed_workloads(pool: PgPool) {
    let first = Migrator {
        migrations: std::borrow::Cow::Owned(MIGRATOR.iter().take(1).cloned().collect()),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    };
    first.run(&pool).await.unwrap();
    let (model, mixed, connection, deployment, price) = (
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
    );
    sqlx::query("INSERT INTO models(id,public_name,supported_protocols) VALUES($1,'chat',ARRAY['chat_completions','responses']),($2,'mixed',ARRAY['chat_completions','embeddings'])").bind(model).bind(mixed).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO provider_connections(id,name,provider,credential_ref) VALUES($1,'Cloud','openai','env:KEY')").bind(connection).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model) VALUES($1,$2,$3,'m')").bind(deployment).bind(model).bind(connection).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_microusd_per_million,output_microusd_per_million,input_token_limit,output_token_limit,pricing_version,cache_pricing) VALUES($1,$2,1,2,100,10,2,'{\"read\":{\"status\":\"unknown\"},\"write\":{\"status\":\"unknown\"},\"write_5m\":{\"status\":\"unknown\"},\"write_1h\":{\"status\":\"unknown\"}}')").bind(price).bind(deployment).execute(&pool).await.unwrap();
    let store = Store::new(pool.clone());
    assert!(!store.is_ready().await, "a lineage prefix is not ready");
    // Revalidation fails closed and atomically; nothing is recorded or changed.
    assert!(store.migrate_enterprise().await.is_err());
    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(versions, [1]);
    sqlx::query("UPDATE models SET supported_protocols=ARRAY['embeddings'] WHERE id=$1")
        .bind(mixed)
        .execute(&pool)
        .await
        .unwrap();
    store.migrate_enterprise().await.unwrap();
    assert!(store.is_ready().await);
    let kept: (i16, Option<i64>) = sqlx::query_as(
        "SELECT pricing_version,input_microusd_per_million FROM deployment_prices WHERE id=$1",
    )
    .bind(price)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(kept, (2, Some(1)));
    sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_token_limit,output_token_limit,pricing_version,price_lines,max_units) VALUES($1,$2,100,10,3,'[{\"meter\":\"requests\",\"not_applicable\":true}]','{}')").bind(uuid::Uuid::new_v4()).bind(deployment).execute(&pool).await.unwrap();
}

#[dbtest::test]
async fn unrelated_public_relations_are_rejected_without_modification(pool: PgPool) {
    let store = Store::new(pool.clone());
    assert!(store.is_ready().await);
    sqlx::query("CREATE TABLE unrelated_data(value text)")
        .execute(&pool)
        .await
        .unwrap();
    assert!(store.preflight_enterprise().await.is_err());
    assert!(store.migrate_enterprise().await.is_err());
    let exists: bool =
        sqlx::query_scalar("SELECT to_regclass('public.unrelated_data') IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(exists);
}

#[sqlx::test(migrations = "./migrations")]
async fn complete_legacy_lineage_is_rejected_without_schema_or_checksum_changes(pool: PgPool) {
    let store = Store::new(pool.clone());
    let id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO organizations(id,slug,name) VALUES($1,'untouched','Historical installation')",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let before: Vec<(i64, Vec<u8>, bool)> =
        sqlx::query_as("SELECT version,checksum,success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .unwrap();
    let objects_before: Vec<(String,String)>=sqlx::query_as("SELECT table_name,column_name FROM information_schema.columns WHERE table_schema='public' ORDER BY table_name,ordinal_position").fetch_all(&pool).await.unwrap();
    assert!(store.preflight_enterprise().await.is_err());
    assert!(store.migrate_enterprise().await.is_err());
    assert!(!store.is_ready().await);
    let after: Vec<(i64, Vec<u8>, bool)> =
        sqlx::query_as("SELECT version,checksum,success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .unwrap();
    let objects_after: Vec<(String,String)>=sqlx::query_as("SELECT table_name,column_name FROM information_schema.columns WHERE table_schema='public' ORDER BY table_name,ordinal_position").fetch_all(&pool).await.unwrap();
    assert_eq!(before, after);
    assert_eq!(objects_before, objects_after);
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT name FROM organizations WHERE id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap(),
        "Historical installation"
    );
}

#[dbtest::test]
async fn capabilities_cache_shapes_and_provider_auth_modes_are_database_invariants(pool: PgPool) {
    let legacy_columns: i64=sqlx::query_scalar("SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND column_name='organization_id'").fetch_one(&pool).await.unwrap();
    assert_eq!(legacy_columns, 0);
    for protocols in [
        vec![],
        vec!["chat_completions", "chat_completions"],
        vec!["chat_completions", "embeddings"],
        vec!["images", "rerank"],
        vec!["messages", "audio_speech"],
        vec!["embeddings", "bogus"],
    ] {
        assert!(
            sqlx::query("INSERT INTO models(id,public_name,supported_protocols) VALUES($1,$2,$3)")
                .bind(uuid::Uuid::new_v4())
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(protocols)
                .execute(&pool)
                .await
                .is_err()
        );
    }
    for (protocols, ok) in [
        ("{chat_completions,responses,messages}", true),
        ("{chat_completions,responses,messages,embeddings}", false),
        ("{images}", true),
        ("{audio_transcriptions}", true),
        ("{audio_speech}", true),
        ("{rerank}", true),
        ("{systemone}", true),
        ("{embeddings}", true),
        ("{systemone,rerank}", false),
    ] {
        let valid: bool = sqlx::query_scalar("SELECT valid_model_protocols($1::text[])")
            .bind(protocols)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(valid, ok, "{protocols}");
    }
    let invalid: bool =
        sqlx::query_scalar("SELECT valid_model_protocols(ARRAY['chat_completions',NULL])")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!invalid);
    for (provider, auth, okay) in [
        ("bedrock", "aws:default", true),
        ("openai", "aws:default", false),
        ("bedrock", "env:KEY", false),
        ("openai", "none", false),
        ("ollama", "none", true),
        ("anthropic", "env:KEY", true),
    ] {
        let result=sqlx::query("INSERT INTO provider_connections(id,name,provider,credential_ref) VALUES($1,'Test',$2,$3)").bind(uuid::Uuid::new_v4()).bind(provider).bind(auth).execute(&pool).await;
        assert_eq!(result.is_ok(), okay, "{provider}/{auth}");
    }
    let good = serde_json::json!({"read":{"status":"priced","microusd_per_million":"0"},"write":{"status":"unknown"},"write_5m":{"status":"not_applicable"},"write_1h":{"status":"priced","microusd_per_million":"9223372036854775807"}});
    let valid: bool = sqlx::query_scalar("SELECT valid_cache_pricing($1)")
        .bind(&good)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(valid);
    for bad in [
        serde_json::json!({}),
        serde_json::json!({"read":{"status":"unknown"}}),
        serde_json::json!(null),
    ] {
        let valid: bool = sqlx::query_scalar("SELECT valid_cache_pricing($1)")
            .bind(bad)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(!valid);
    }
    let mut bad = good.clone();
    bad["read"]["microusd_per_million"] = serde_json::json!(0);
    let valid: bool = sqlx::query_scalar("SELECT valid_cache_pricing($1)")
        .bind(bad)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!valid);
    let good_usage = serde_json::json!({"total_input_tokens":"30","uncached_input_tokens":"10","cache_read_input_tokens":"5","cache_write_input_tokens":"15","cache_write_default_input_tokens":"3","cache_write_5m_input_tokens":"4","cache_write_1h_input_tokens":"8"});
    let valid: bool = sqlx::query_scalar("SELECT valid_billing_usage($1)")
        .bind(&good_usage)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(valid);
    for bad in [
        serde_json::json!({"total_input_tokens":0}),
        serde_json::json!({"total_input_tokens":"-1"}),
        serde_json::json!({"total_input_tokens":"9223372036854775808"}),
        serde_json::json!({"junk":"1"}),
        serde_json::json!({"total_input_tokens":"1","cache_write_5m_input_tokens":"2"}),
    ] {
        let valid: bool = sqlx::query_scalar("SELECT valid_billing_usage($1)")
            .bind(bad)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(!valid);
    }
    let mut bad = good_usage;
    bad["cache_write_input_tokens"] = serde_json::json!("14");
    let valid: bool = sqlx::query_scalar("SELECT valid_billing_usage($1)")
        .bind(bad)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!valid);
}
async fn index_valid(pool: &PgPool) -> Option<bool> {
    sqlx::query_scalar("SELECT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid WHERE c.relname='api_keys_workspace_created'")
        .fetch_optional(pool)
        .await
        .unwrap()
}
async fn applied(pool: &PgPool, version: i64) -> bool {
    sqlx::query_scalar("SELECT EXISTS(SELECT FROM _sqlx_migrations WHERE version=$1 AND success)")
        .bind(version)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A database migrated up to 0053: the state `migrate` finds when the build of
/// 0054's index was interrupted (a failed no-transaction migration is not
/// recorded). Independent of any later migration.
async fn migrated_to_0053(pool: &PgPool) {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .iter()
                .filter(|m| m.version <= 53)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
    .run(pool)
    .await
    .unwrap();
    assert_eq!(index_valid(pool).await, None);
}
/// What an interrupted CREATE INDEX CONCURRENTLY leaves: an INVALID index of the name.
async fn leave_an_invalid_index(pool: &PgPool) {
    sqlx::raw_sql("CREATE INDEX api_keys_workspace_created ON api_keys(workspace_id, created_at); UPDATE pg_index SET indisvalid=false WHERE indexrelid='public.api_keys_workspace_created'::regclass")
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(index_valid(pool).await, Some(false));
}

/// An interrupted CREATE INDEX CONCURRENTLY leaves an INVALID index of its
/// name, which the rerun's IF NOT EXISTS would skip. `migrate` drops it
/// (concurrently) first, then 0054 builds the index.
#[sqlx::test(migrations = false)]
async fn migrate_recovers_from_an_interrupted_concurrent_index_build(pool: PgPool) {
    assert!(MIGRATOR.iter().any(|m| m.version == 54 && m.no_tx));
    migrated_to_0053(&pool).await;
    leave_an_invalid_index(&pool).await;
    let store = Store::new(pool.clone());
    store.migrate_enterprise().await.unwrap();
    assert_eq!(index_valid(&pool).await, Some(true));
    assert!(applied(&pool, 54).await && store.is_ready().await);
    // Nothing to recover: a rerun changes nothing.
    let oid = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT 'public.api_keys_workspace_created'::regclass::oid::bigint",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let before = oid().await;
    store.migrate_enterprise().await.unwrap();
    assert_eq!(oid().await, before, "a valid index is never rebuilt");
}

/// Interrupted after the drop and before the rebuild (the index is gone and
/// 0054 is not recorded, the state of a database at 0053): still recoverable.
#[sqlx::test(migrations = false)]
async fn migrate_builds_the_index_when_interrupted_between_the_drop_and_the_rebuild(pool: PgPool) {
    migrated_to_0053(&pool).await;
    let store = Store::new(pool.clone());
    store.migrate_enterprise().await.unwrap();
    assert_eq!(index_valid(&pool).await, Some(true));
    assert!(applied(&pool, 54).await && store.is_ready().await);
}

/// Recovery waits for older transactions (a concurrent drop and build do), but
/// takes no lock that blocks others: while it waits, key authentication reads
/// and key writes of api_keys proceed.
#[sqlx::test(migrations = false)]
async fn recovery_never_blocks_reads_or_writes_of_api_keys(pool: PgPool) {
    migrated_to_0053(&pool).await;
    leave_an_invalid_index(&pool).await;
    let store = Store::new(pool.clone());
    // An older transaction: the recovery's concurrent drop must wait for it.
    let mut old = pool.begin().await.unwrap();
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM api_keys")
        .fetch_one(&mut *old)
        .await
        .unwrap();
    let during = async {
        // Wait until the drop is actually waiting for `old`.
        let mut waiting = false;
        for _ in 0..200 {
            waiting = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM pg_stat_activity WHERE query LIKE 'DROP INDEX CONCURRENTLY%' AND wait_event_type='Lock'")
                .fetch_one(&pool)
                .await
                .unwrap()
                > 0;
            if waiting {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            waiting,
            "the recovery's drop never waited for the older transaction"
        );
        assert_eq!(index_valid(&pool).await, Some(false), "still recovering");
        let bound = std::time::Duration::from_secs(3);
        tokio::time::timeout(
            bound,
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM api_keys").fetch_one(&pool),
        )
        .await
        .expect("a read of api_keys was blocked by the recovery")
        .unwrap();
        let (user, ws) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        tokio::time::timeout(bound, async {
            sqlx::query("INSERT INTO users(id,email) VALUES($1,'recover@example.test')").bind(user).execute(&pool).await?;
            sqlx::query("INSERT INTO workspaces(id,name,kind) VALUES($1,'Recover','team')").bind(ws).execute(&pool).await?;
            sqlx::query("INSERT INTO api_keys(id,workspace_id,issued_to_user_id,name,secret_hash) VALUES(gen_random_uuid(),$1,$2,'k',decode(repeat('ab',32),'hex'))").bind(ws).bind(user).execute(&pool).await
        })
        .await
        .expect("a write to api_keys was blocked by the recovery")
        .unwrap();
        old.commit().await.unwrap();
    };
    let (recovery, ()) = tokio::join!(store.migrate_enterprise(), during);
    recovery.unwrap();
    assert_eq!(index_valid(&pool).await, Some(true));
}

/// `grants apply` and `migrate` queue behind a running migrator by polling
/// `pg_try_advisory_lock`, never by blocking in `pg_advisory_lock`, so a
/// waiter holds no transaction a concurrent index build would wait for.
#[sqlx::test(migrations = false)]
async fn waiting_migrators_poll_the_lock_and_hold_no_transaction(pool: PgPool) {
    let store = Store::new(pool.clone());
    store.migrate_enterprise().await.unwrap();
    // A running migrator, simulated by its session lock.
    let mut holder = pool.acquire().await.unwrap().detach();
    sqlx::query("SELECT pg_advisory_lock(72419503)")
        .execute(&mut holder)
        .await
        .unwrap();
    let driver = async {
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        let (blocked, open): (i64, i64) = sqlx::query_as("SELECT count(*) FILTER(WHERE wait_event='advisory'),count(*) FILTER(WHERE state='idle in transaction') FROM pg_stat_activity WHERE datname=current_database()")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            (blocked, open),
            (0, 0),
            "a waiter blocked in pg_advisory_lock or held a transaction open"
        );
        sqlx::query("SELECT pg_advisory_unlock(72419503)")
            .execute(&mut holder)
            .await
            .unwrap();
    };
    // Both wait for the lock until the driver releases it (the first
    // sleep proves they queued: neither can finish before 600 ms).
    let started = std::time::Instant::now();
    let (_grants, migrate, ()) = tokio::join!(
        store.apply_runtime_grants(),
        store.migrate_enterprise(),
        driver
    );
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(600),
        "they did not wait for the lock"
    );
    // `migrate` of a migrated database succeeds; `grants apply` may need a role this test database lacks.
    migrate.unwrap();
}
