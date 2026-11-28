//! Residency is read again at a job's admission (#893): a video whose route
//! was chosen before the model came to require a residency that route lacks
//! is refused there, with nothing written; the same admission before the
//! change succeeds.
use super::db_tests::{Fake, jobs, video_request, video_setup};
use super::*;
use crate::{
    governance::tests::db::fixture,
    inference::{types::WorkloadKind, workload::OutputReservation},
};
use sqlx::PgPool;

#[dbtest::test]
async fn a_video_route_chosen_before_a_residency_change_is_refused_at_admission(pool: PgPool) {
    let f = fixture(pool).await;
    video_setup(&f).await;
    let fake = Fake::default();
    let j = jobs(&f, &fake, false).await;
    sqlx::query("INSERT INTO deployment_routing(deployment_id,residency) VALUES($1,'us')")
        .bind(f.deployment)
        .execute(&f.store.pool)
        .await
        .unwrap();
    let admit = async |id: Uuid| {
        let (target, _, request) = j.video_route(&f.principal, &video_request(), id).await?;
        let seconds = request.seconds.ok_or(InferenceError::Configuration)?;
        let admission = WorkloadAdmission {
            kind: WorkloadKind::Videos,
            output: OutputReservation::None,
            unit_ceilings: unit_ceilings(1, u64::from(seconds) * 1000),
        };
        let check = crate::governance::VideoCheck {
            seconds,
            size: request.size.clone(),
        };
        Ok::<_, JobError>((target, admission, check))
    };
    let written = async |id: Uuid| -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM governance_reservations WHERE execution_id=$1")
            .bind(id)
            .fetch_one(&f.store.pool)
            .await
            .unwrap()
    };
    // Before any change: admitted.
    let control = Uuid::new_v4();
    let (target, admission, check) = admit(control).await.unwrap();
    let attempt = j
        .admit_video(
            f.principal,
            control,
            &video_request(),
            &target,
            &admission,
            &check,
        )
        .await;
    assert!(attempt.is_ok(), "the control is admitted");
    assert_eq!(written(control).await, 1);
    // The route is chosen, then the model comes to require `eu`.
    let id = Uuid::new_v4();
    let (target, admission, check) = admit(id).await.unwrap();
    sqlx::query("INSERT INTO routing_policies(model_id,required_residency) SELECT model_id,'eu' FROM deployments WHERE id=$1")
        .bind(f.deployment)
        .execute(&f.store.pool)
        .await
        .unwrap();
    let refused = j
        .admit_video(
            f.principal,
            id,
            &video_request(),
            &target,
            &admission,
            &check,
        )
        .await;
    assert!(
        matches!(
            refused,
            Err(JobError::Inference(InferenceError::ModelUnavailable))
        ),
        "refused at admission"
    );
    assert_eq!(written(id).await, 0, "no hold written");
}
