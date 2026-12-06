use super::*;

#[test]
fn job_writes_are_fenced_or_inventoried() {
    let sites = production_writes(tree::production);
    assert!(!sites.is_empty(), "missing job sources or inventory");
    let diff = compare(sites, INVENTORY);
    assert!(
        diff.is_empty(),
        "Job writes with no claim predicate or pinned reason:\n{}",
        diff.join("\n")
    );
}

#[test]
fn planted_job_and_segment_writes_require_a_fence() {
    let file = syn::parse_quote! {
        /// A poller cannot UPDATE async_jobs without a claim.
        fn rogue_poller() {
            sqlx::query("UPDATE async_jobs SET state='completed' WHERE id=$1");
            sqlx::query!("WITH s AS (SELECT 1) INSERT INTO public.\"batch_segments\" VALUES ($1)");
        }
    };
    let diff = compare(writes("jobs/poller.rs", &file), "");
    assert_eq!(diff.len(), 2, "{diff:?}");
    assert!(diff[0].starts_with("+ jobs/poller.rs | rogue_poller | UPDATE async_jobs"));
    assert!(diff[1].contains("INSERT INTO public.\"batch_segments\""));
}

#[test]
fn only_mandatory_runner_equalities_are_a_direct_fence() {
    for (clause, expected) in [
        ("id=$1 AND runner_id=$2 AND runner_epoch=$3", true),
        (
            "id=$1 AND runner_id=$2 AND runner_epoch=$3 AND (state='queued' OR state='in_progress')",
            true,
        ),
        ("id=$1 AND runner_id=$2 AND runner_epoch=$3 OR true", false),
        ("id=$1 AND runner_id=$2 /* AND runner_epoch=$3 */", false),
        (
            "id=$1 AND runner_id=$2 AND 'runner_epoch=$3'='runner_epoch=$3'",
            false,
        ),
    ] {
        let query = format!("UPDATE async_jobs SET state='completed' WHERE {clause}");
        assert_eq!(direct_fence(&Sql::parse(&query)), expected, "{clause}");
    }
}

#[test]
fn child_write_needs_the_transaction_that_holds_its_claim() {
    let cases: [(Expr, usize); 2] = [
        (syn::parse_quote!(&mut *tx), 0),
        (syn::parse_quote!(&store.pool), 1),
    ];
    for (executor, expected) in cases {
        let file = syn::parse2(quote::quote! {
            impl BatchFence {
                async fn insert_segment(&self) {
                    let mut tx = self.begin(store, Hold::Update).await?;
                    sqlx::query("INSERT INTO batch_segments(job_id, file_id) VALUES($1,$2)")
                        .bind(self.job).bind(file).execute(#executor).await?;
                }
            }
        })
        .unwrap();
        assert_eq!(writes("jobs/fence.rs", &file).len(), expected);
    }
}

#[test]
fn the_inventory_rejects_stale_entries_and_duplicate_writes() {
    let site = "jobs/store.rs | create | INSERT INTO async_jobs VALUES ($1)";
    let entry = format!("{site} | Creates the job before any claim exists.");
    assert!(compare(vec![site.to_owned()], &entry).is_empty());
    assert_eq!(compare(Vec::new(), &entry), [format!("- {site}")]);
    assert_eq!(
        compare(vec![site.to_owned(), site.to_owned()], &entry),
        [format!("+ {site}")],
    );
}

#[test]
fn planted_sql_forms_require_inventory() {
    for sql in [
        "UPDATE batch_route_waits SET ready=true",
        "UPDATE async_jobs SET state='failed' /* /* nested */ WHERE id=$1 AND runner_id=$2 AND runner_epoch=$3 AND */ WHERE true",
        "UPDATE async_jobs SET state=$$failed$$ WHERE id=$1 AND runner_id=$2 AND runner_epoch=$3",
        "UPDATE async_jobs SET state=$tag$failed$tag$ WHERE id=$1 AND runner_id=$2 AND runner_epoch=$3",
        "MERGE INTO public.batch_lines USING source ON false WHEN NOT MATCHED THEN INSERT VALUES (1)",
        "MERGE batch_lines USING source ON false WHEN NOT MATCHED THEN INSERT VALUES (1)",
        "TRUNCATE TABLE unrelated, ONLY public.batch_segments",
        "TRUNCATE batch_route_waits",
        "DO $$BEGIN DELETE FROM batch_route_waits; END;$$",
        "/* /* nested */ ' */ DELETE FROM batch_route_waits",
    ] {
        let file = syn::parse_quote! { fn rogue() { sqlx::query(#sql); } };
        assert_eq!(
            compare(writes("jobs/poller.rs", &file), "").len(),
            1,
            "{sql}"
        );
    }
    let file = syn::parse_quote! {
        fn rogue() {
            sqlx::query(core::concat!("UPDATE async_", "jobs SET state='failed'"));
        }
        macro_rules! rogue {
            () => { sqlx::query(std::concat!("DELETE FROM batch_", "route_waits")) };
        }
    };
    assert_eq!(compare(writes("jobs/poller.rs", &file), "").len(), 2);
}

#[test]
fn planted_external_query_sources_are_refused_in_jobs() {
    let file = syn::parse_quote! {
        fn rogue() {
            sqlx::QueryBuilder::new("UPDATE ");
            let _ = core::include_str!("write.sql");
            sqlx::query_file!("write.sql");
            sqlx::query_file_as!(Job, "write.sql");
        }
    };
    assert_eq!(compare(writes("jobs/poller.rs", &file), "").len(), 4);
}

#[test]
fn only_a_live_unshadowed_claim_guards_a_child_write() {
    let query: Expr = syn::parse_quote! {
        sqlx::query("UPDATE batch_lines SET state='failed' WHERE job_id=$1")
            .bind(self.job).execute(&mut *tx).await?
    };
    let cases: [syn::Block; 13] = [
        syn::parse_quote!({ tx = other; #query; }),
        syn::parse_quote!({ { tx = other; } #query; }),
        syn::parse_quote!({ if test { tx = other; } #query; }),
        syn::parse_quote!({ tx.commit().await?; #query; }),
        syn::parse_quote!({ let f = |mut tx| async { #query; }; }),
        syn::parse_quote!({ async fn nested(mut tx: Transaction) { #query; } }),
        syn::parse_quote!({ match other { Some(mut tx) => { #query; }, None => {} } }),
        syn::parse_quote!({ if let Some(mut tx) = other { #query; } }),
        syn::parse_quote!({ if let Some(mut tx) = other && { #query; true } {} }),
        syn::parse_quote!({ let (mut tx,) = other; #query; }),
        syn::parse_quote!({ let mut change = || { tx = other; }; change(); #query; }),
        syn::parse_quote!({ loop { #query; tx = other; } }),
        syn::parse_quote!({
            sqlx::query("UPDATE batch_lines SET state=$2 WHERE job_id=$1")
                .bind(self.job)
                .bind({
                    tx = other;
                    "failed"
                })
                .execute(&mut *tx)
                .await?;
        }),
    ];
    for case in cases {
        let file = syn::parse_quote! {
            impl BatchFence {
                async fn run(&self) {
                    let mut tx = self.begin(store, Hold::Update).await?;
                    #case
                }
            }
        };
        assert_eq!(
            writes("jobs/fence.rs", &file).len(),
            1,
            "{}",
            case.to_token_stream()
        );
    }

    let file = syn::parse_quote! {
        impl BatchFence {
            async fn run(&self) {
                let mut tx = self.begin(store, Hold::Update).await?;
                if let Some(mut tx) = other { #query; }
                #query;
            }
        }
    };
    assert_eq!(writes("jobs/fence.rs", &file).len(), 1);
}

#[test]
fn suspicious_sql_is_not_guarded_even_in_a_claimed_transaction() {
    for sql in [
        "UPDATE batch_lines SET state='failed' /* /* nested */ WHERE job_id=$1 AND */ WHERE true",
        "UPDATE batch_lines SET state=$$failed$$ WHERE job_id=$1",
        "UPDATE batch_lines SET state=$tag$failed$tag$ WHERE job_id=$1",
    ] {
        let file = syn::parse_quote! {
            impl BatchFence {
                async fn run(&self) {
                    let mut tx = self.begin(store, Hold::Update).await?;
                    sqlx::query(#sql).bind(self.job).execute(&mut *tx).await?;
                }
            }
        };
        assert_eq!(writes("jobs/fence.rs", &file).len(), 1, "{sql}");
    }
}

#[test]
fn planted_writes_outside_jobs_are_found_in_both_crates() {
    let read = |path: &std::path::Path| {
        Some(
            match path.to_str()? {
                "lib.rs" => "mod management;",
                "main.rs" => "mod commands;",
                "management.rs" => {
                    r#"fn rogue() { sqlx::query("UPDATE async_jobs SET settled_at=now()"); }"#
                }
                "commands.rs" => r#"fn rogue() { sqlx::query("DELETE FROM batch_route_waits"); }"#,
                _ => return None,
            }
            .to_owned(),
        )
    };
    let diff = compare(
        production_writes(|entry| tree::load_tree(&read, entry, entry == "main.rs")),
        "",
    );
    assert_eq!(diff.len(), 2, "{diff:?}");
    assert!(diff[0].starts_with("+ management.rs | rogue | UPDATE async_jobs"));
    assert!(diff[1].starts_with("+ commands.rs | rogue | DELETE FROM batch_route_waits"));
}
