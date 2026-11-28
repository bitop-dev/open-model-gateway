//! Residency is read again at a job's admission (#893): a video created on a
//! replica whose route snapshot predates a residency change (it never
//! refreshes) is planned on the old reading and refused at admission, before
//! its provider create and with nothing written; the same create before the
//! change succeeds.
use super::db_tests::{Fake, test_files, upstream_video, video_request, video_setup};
use super::*;
use crate::governance::tests::db::fixture;
use sqlx::PgPool;

/// A video create on a stale replica, before and after `change` (one SQL
/// statement; `{model}` and `{route}` are substituted), with the route
/// labelled `label` under `required`.
async fn stale_video(pool: PgPool, label: &str, required: Option<&str>, change: &str) {
    let f = fixture(pool.clone()).await;
    video_setup(&f).await;
    sqlx::query("INSERT INTO deployment_routing(deployment_id,residency) VALUES($1,$2)")
        .bind(f.deployment)
        .bind(label)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO routing_policies(model_id,required_residency) VALUES($1,$2)")
        .bind(f.model)
        .bind(required)
        .execute(&pool)
        .await
        .unwrap();
    let fake = Fake::default();
    let mut registry = ProviderRegistry::default();
    registry.register(Arc::new(fake.clone())).unwrap();
    let stale = crate::cache::invalidation_tests::stale_replica(&pool).await;
    let j = Jobs::with(stale, registry, JobLimits::default()).with_files(Some(test_files().await));
    let jobs = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM async_jobs")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    // Before the change: created (and the route snapshot cached).
    fake.push_video(upstream_video(JobState::Queued, None));
    j.create_video(f.principal, video_request(), Uuid::new_v4())
        .await
        .unwrap();
    let (sent, created) = (fake.calls().len(), jobs().await);
    let change = change
        .replace("{model}", &f.model.to_string())
        .replace("{route}", &f.deployment.to_string());
    sqlx::raw_sql(&change).execute(&pool).await.unwrap();
    let id = Uuid::new_v4();
    let refused = j.create_video(f.principal, video_request(), id).await;
    assert!(
        matches!(
            refused,
            Err(JobError::Inference(InferenceError::ModelUnavailable))
        ),
        "refused at admission"
    );
    assert_eq!(fake.calls().len(), sent, "nothing sent");
    assert_eq!(jobs().await, created, "no job");
    let held: i64 =
        sqlx::query_scalar("SELECT count(*) FROM governance_reservations WHERE execution_id=$1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(held, 0, "no hold");
}

#[dbtest::test]
async fn a_video_planned_before_a_required_residency_is_refused(pool: PgPool) {
    stale_video(
        pool,
        "us",
        None,
        "UPDATE routing_policies SET required_residency='eu' WHERE model_id='{model}'",
    )
    .await;
}

#[dbtest::test]
async fn a_video_planned_before_its_route_was_relabelled_is_refused(pool: PgPool) {
    stale_video(
        pool,
        "eu",
        Some("eu"),
        "UPDATE deployment_routing SET residency='us' WHERE deployment_id='{route}'",
    )
    .await;
}
