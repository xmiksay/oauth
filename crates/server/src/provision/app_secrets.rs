//! The client secret of a declared application (`client_secret_env`, #123),
//! registered like a caller-supplied secret of the management API
//! (`api::secret_register`). Read on every run: a value no managed secret
//! of the app carries replaces them (rotation), the value of an API-added
//! secret adopts that secret, and without `client_secret_env` the app's
//! managed secrets are deleted. Secrets apply didn't register or adopt
//! (`managed = false`) are never touched. Neither the value nor its hash
//! reaches the change log or the audit events.

use anyhow::{Context, bail};
use entity::{applications, client_secrets, enums::ClientType};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter,
    QueryOrder,
};
use serde_json::json;
use zeroize::Zeroizing;

use super::{Env, ctx::Ctx, spec::AppSpec};
use crate::{
    api::{
        apps_secrets::{DEFAULT_DAYS, delete, removed_details},
        secret_register::{Registered, register},
        secret_value,
    },
    audit::{EventType, Target},
    secret,
};

/// `app` was locked (or inserted) by apply's transaction: `register` and
/// the per-app cap rely on it.
pub async fn apply(
    conn: &impl ConnectionTrait,
    cx: &mut Ctx,
    app: &applications::Model,
    spec: &AppSpec,
    env: Env<'_>,
) -> anyhow::Result<()> {
    let value = spec
        .client_secret_env
        .as_deref()
        .map(|var| read(var, env))
        .transpose()?;
    if value.is_some() && app.client_type == ClientType::Public {
        bail!("public clients can't have a `client_secret_env`");
    }
    let target = Some(Target::Application(app.id));
    let managed = client_secrets::Entity::find()
        .filter(client_secrets::Column::TenantId.eq(app.tenant_id))
        .filter(client_secrets::Column::ApplicationId.eq(app.id))
        .filter(client_secrets::Column::Managed.eq(true))
        .order_by_asc(client_secrets::Column::Id)
        .all(conn)
        .await?;
    let wanted = value.as_deref().map(|v| secret::hash(v));
    // Removals first: they free room under the per-app cap.
    let mut replaced = false;
    for old in &managed {
        if wanted
            .as_ref()
            .is_some_and(|w| secret::ct_eq(&old.secret_hash, w))
        {
            continue;
        }
        if delete(conn, app, old.id).await? {
            replaced = true;
            let details = removed_details(old.id);
            cx.audit(conn, EventType::ApplicationSecretRemove, target, details)
                .await?;
        }
    }
    let has_value = value.is_some();
    let (mut created, mut adopted) = (false, false);
    if let Some(value) = value {
        let days = (!cx.non_expiring_secrets).then_some(DEFAULT_DAYS);
        match register(conn, app, days, None, Some(value), true).await? {
            Registered::Existing(row) if row.managed => {}
            Registered::Existing(row) => {
                let mut active: client_secrets::ActiveModel = row.into();
                active.managed = Set(true);
                active.update(conn).await?;
                adopted = true;
            }
            Registered::Created(row, _) => {
                let details = json!({
                    "secret_id": row.id,
                    "never_expires": days.is_none(),
                    "caller_supplied": true,
                });
                cx.audit(conn, EventType::ApplicationSecretAdd, target, details)
                    .await?;
                created = true;
            }
        }
    }
    if let Some(change) = change(has_value, created, adopted, replaced) {
        cx.note(format!(
            "~ application {}: client_secret: {change}",
            app.client_id
        ));
    }
    Ok(())
}

/// The variable's value, checked like a caller-supplied API secret (the
/// error never quotes it).
fn read(var: &str, env: Env<'_>) -> anyhow::Result<Zeroizing<String>> {
    let value = env(var)
        .filter(|v| !v.is_empty())
        .map(Zeroizing::new)
        .with_context(|| format!("environment variable `{var}` (client secret) is not set"))?;
    secret_value::validate(&value)
        .with_context(|| format!("environment variable `{var}` (client secret)"))?;
    Ok(value)
}

/// The change-log word for what happened: `declared` = the file names a
/// value, `replaced` = managed secrets were deleted. `None`: unchanged.
fn change(declared: bool, created: bool, adopted: bool, replaced: bool) -> Option<&'static str> {
    match (created, adopted, replaced) {
        (true, _, false) => Some("set"),
        (_, true, false) => Some("adopted"),
        (_, true, true) => Some("rotated, adopted"),
        (_, false, true) if declared => Some("rotated"),
        (_, false, true) => Some("removed"),
        (false, false, false) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_are_named_without_values() {
        assert_eq!(change(true, true, false, false), Some("set"));
        assert_eq!(change(true, true, false, true), Some("rotated"));
        assert_eq!(change(true, false, true, false), Some("adopted"));
        assert_eq!(change(true, false, true, true), Some("rotated, adopted"));
        // The value is an older managed secret's: the others go.
        assert_eq!(change(true, false, false, true), Some("rotated"));
        assert_eq!(change(false, false, false, true), Some("removed"));
        assert_eq!(change(true, false, false, false), None);
        assert_eq!(change(false, false, false, false), None);
    }
}
