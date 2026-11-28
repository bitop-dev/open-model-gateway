//! A route's PATCH: its enablement, through the typed enablement operation
//! (revision and history, 0067), its image-input opt-in (0094, #24), its
//! PDF document opt-in (0102, #51) and its video options (0097, #52), which
//! are audited but are not enablement.
use super::*;
use resources::{
    Enabled, audit, catalog_tx, configuration_actor, platform_role_snapshot,
    require_platform_admin, toggle,
};

/// A route's update: its enablement (with its revision and history, 0067),
/// its image-input opt-in (0094), its document opt-in (0102), its video
/// options (0097; `null` clears them), or several, in one transaction. A
/// closed object, or the existing positional form `[enabled, image_input]`
/// (at most two items: the other fields are set only in the object form).
pub(super) struct DeploymentUpdate {
    enabled: Option<bool>,
    image_input: Option<bool>,
    document_input: Option<bool>,
    video: Option<Option<super::deployment_video::VideoOptions>>,
}
/// The fields of the object form.
const FIELDS: &[&str] = &["enabled", "image_input", "document_input", "video"];
impl<'de> Deserialize<'de> for DeploymentUpdate {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'de> serde::de::Visitor<'de> for Visit {
            type Value = DeploymentUpdate;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a route update object, or [enabled, image_input]")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<Self::Value, A::Error> {
                let enabled = a.next_element::<Option<bool>>()?.flatten();
                let image_input = a.next_element::<Option<bool>>()?.flatten();
                if a.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(3, &self));
                }
                Ok(DeploymentUpdate {
                    enabled,
                    image_input,
                    document_input: None,
                    video: None,
                })
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<Self::Value, A::Error> {
                let mut update = DeploymentUpdate {
                    enabled: None,
                    image_input: None,
                    document_input: None,
                    video: None,
                };
                let mut seen = std::collections::BTreeSet::new();
                while let Some(key) = a.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    match key.as_str() {
                        "enabled" => update.enabled = a.next_value()?,
                        "image_input" => update.image_input = a.next_value()?,
                        "document_input" => update.document_input = a.next_value()?,
                        // `null` is a value here: it clears the options.
                        "video" => update.video = Some(a.next_value()?),
                        other => {
                            return Err(serde::de::Error::unknown_field(other, FIELDS));
                        }
                    }
                }
                Ok(update)
            }
        }
        d.deserialize_struct("DeploymentUpdate", FIELDS, Visit)
    }
}
pub(super) async fn update_deployment(
    State(s): State<Store>,
    Extension(u): Extension<ManagementPrincipal>,
    Path(id): Path<Uuid>,
    Json(b): Json<DeploymentUpdate>,
) -> DetailedResult {
    match b {
        DeploymentUpdate {
            enabled: Some(enabled),
            image_input: None,
            document_input: None,
            video: None,
        } => toggle(s, u, id, Enabled { enabled }, "deployments").await,
        DeploymentUpdate {
            enabled: None,
            image_input: None,
            document_input: None,
            video: None,
        } => Err(invalid().into()),
        DeploymentUpdate {
            enabled,
            image_input,
            document_input,
            video,
        } => {
            let mut tx = catalog_tx(&s, &u, true).await?;
            configuration_actor(&mut tx, &u).await?;
            if let Some(enabled) = enabled {
                let change = super::deployment_configuration::DeploymentChange::prepare(
                    &mut tx,
                    &u,
                    id,
                    &Enabled { enabled },
                )
                .await?;
                change.apply(&mut tx).await?;
            } else {
                // Without an enablement change, `DeploymentChange::prepare`
                // (which checks it) does not run: check live authority here.
                require_platform_admin(&platform_role_snapshot(&mut tx, u.user_id()).await?)?;
            }
            if let Some(on) = image_input {
                set_opt_in(&mut tx, &u, id, OptIn::Image, on).await?;
            }
            if let Some(on) = document_input {
                set_opt_in(&mut tx, &u, id, OptIn::Document, on).await?;
            }
            if let Some(video) = video {
                super::deployment_video::set_video_options(&mut tx, &u, id, video).await?;
            }
            tx.commit().await?;
            Ok(ok())
        }
    }
}
/// A route's opt-in to a kind of input its upstream model reads.
#[derive(Clone, Copy)]
pub(super) enum OptIn {
    /// Inline images (0094).
    Image,
    /// PDF documents (0102).
    Document,
}
impl OptIn {
    /// The column, which is also the audit metadata key: a fixed name, never
    /// client text, so it can be part of the statement.
    fn column(self) -> &'static str {
        match self {
            Self::Image => "image_input",
            Self::Document => "document_input",
        }
    }
    fn action(self) -> &'static str {
        match self {
            Self::Image => "deployment.image_input_changed",
            Self::Document => "deployment.document_input_changed",
        }
    }
}
/// Audits the opt-ins a route is created with turned on, like a later
/// change of them (one that starts off is not a change).
pub(super) async fn audit_at_creation(
    tx: &mut Transaction<'_, Postgres>,
    u: &impl Actor,
    id: Uuid,
    opt_ins: &[(OptIn, bool)],
) -> Result<(), ManagementError> {
    for &(opt_in, on) in opt_ins {
        if on {
            audit_change(tx, u, id, opt_in, true).await?;
        }
    }
    Ok(())
}
async fn audit_change(
    tx: &mut Transaction<'_, Postgres>,
    u: &impl Actor,
    id: Uuid,
    opt_in: OptIn,
    on: bool,
) -> Result<(), ManagementError> {
    let metadata = json!({ opt_in.column(): on });
    audit(
        tx,
        u,
        None,
        opt_in.action(),
        "deployment",
        Some(id),
        metadata,
    )
    .await?;
    Ok(())
}
/// Records a route's opt-in and audits a change. The caller holds an
/// exclusive `catalog_tx` and live Platform Admin authority.
async fn set_opt_in(
    tx: &mut Transaction<'_, Postgres>,
    u: &ManagementPrincipal,
    id: Uuid,
    opt_in: OptIn,
    on: bool,
) -> Result<(), ManagementError> {
    let column = opt_in.column();
    let before: Option<bool> =
        sqlx::query_scalar(&format!("SELECT {column} FROM deployments WHERE id=$1"))
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?;
    let Some(before) = before else {
        return Err(missing().into());
    };
    if before == on {
        return Ok(());
    }
    sqlx::query(&format!("UPDATE deployments SET {column}=$2 WHERE id=$1"))
        .bind(id)
        .bind(on)
        .execute(&mut **tx)
        .await?;
    audit_change(tx, u, id, opt_in, on).await
}
