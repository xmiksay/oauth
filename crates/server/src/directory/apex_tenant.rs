//! `APEX_TENANT`, adopted once: the tenant served on the apex is the one
//! whose stored placement is `apex`; the variable only names the tenant to
//! give that placement when none has it yet (deployments from before
//! placements existed).

use anyhow::{Context, bail};
use entity::{
    enums::{Outcome, TenantPlacement},
    tenants,
};
use sea_orm::{
    ActiveEnum, ActiveValue::Set, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter,
};
use serde_json::json;

use crate::{
    audit::{self, Actor, Event, EventType, Target},
    config::Config,
};

fn disabled(slug: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "APEX_TENANT `{slug}` is disabled; enable it (with APEX_TENANT unset) or unset \
         APEX_TENANT"
    )
}

/// Startup (`db::migrate_and_reconcile`, inside its locked transaction):
/// with `APEX_TENANT` set and no `apex` tenant stored, the named tenant
/// (existing, enabled, regular, on its subdomain) becomes it; naming another
/// tenant than the stored one is refused. Either way the variable is ignored
/// from then on, which the warning says.
pub async fn adopt(conn: &impl ConnectionTrait, config: &Config) -> anyhow::Result<()> {
    let Some(slug) = config.apex_tenant.as_deref() else {
        return Ok(());
    };
    let stored = tenants::Entity::find()
        // The slot, not `placement`: its UNIQUE key makes it at most one row.
        .filter(tenants::Column::ApexSlot.eq(true))
        .one(conn)
        .await
        .context("looking up the apex tenant")?;
    if let Some(apex) = stored {
        if apex.slug != slug {
            bail!(
                "APEX_TENANT `{slug}`, but tenant `{}` is the apex tenant: the apex tenant is \
                 stored and APEX_TENANT only adopts one once. Unset APEX_TENANT",
                apex.slug
            );
        }
        tracing::warn!(
            tenant = slug,
            "APEX_TENANT is ignored: the tenant is stored as the apex tenant; unset it (a dev .env \
         keeps it for the Vite dev server)"
        );
        return Ok(());
    }
    let named = tenants::Entity::find()
        .filter(tenants::Column::Slug.eq(slug))
        .one(conn)
        .await
        .context("looking up the APEX_TENANT tenant")?;
    let tenant = match named {
        None => bail!(
            "APEX_TENANT `{slug}`: no such tenant. Create it on the system tenant's admin \
             center (with APEX_TENANT unset), then set APEX_TENANT"
        ),
        Some(t) if t.is_system => {
            bail!("APEX_TENANT `{slug}` is the system tenant, which can't be served on the apex")
        }
        Some(t) if t.disabled => return Err(disabled(slug)),
        Some(t) if t.placement != TenantPlacement::Subdomain => bail!(
            "APEX_TENANT `{slug}` is not a subdomain tenant, only one can be adopted; \
             unset APEX_TENANT"
        ),
        Some(t) => t,
    };
    // No row lock before the write: the UPDATE re-checks `disabled` itself,
    // so a concurrent disable (the tenants API's PATCH locks the row) either
    // commits first and this matches nothing, or waits and then sees the
    // adopted placement (403). Holding the tenant row any earlier would only
    // widen the window in which MySQL's FK checks (shared locks on it) can
    // deadlock against `builtin_apps::reconcile_all` below.
    let placement = TenantPlacement::Apex;
    let changes = tenants::ActiveModel {
        placement: Set(placement),
        apex_slot: Set(placement.apex_slot()),
        custom_slot: Set(placement.custom_slot(None)),
        updated_at: Set(chrono::Utc::now().fixed_offset()),
        ..Default::default()
    };
    let adopted = tenants::Entity::update_many()
        .set(changes)
        .filter(tenants::Column::Id.eq(tenant.id))
        .filter(tenants::Column::Disabled.eq(false))
        .filter(tenants::Column::Placement.eq(TenantPlacement::Subdomain))
        .exec(conn)
        .await
        .context("adopting the apex tenant")?;
    if adopted.rows_affected != 1 {
        return Err(disabled(slug));
    }
    audit::record(
        conn,
        Event {
            tenant_id: tenant.id,
            actor: Actor::System,
            event_type: EventType::TenantUpdate,
            target: Some(Target::Tenant(tenant.id)),
            outcome: Outcome::Success,
            ip: None,
            details: json!({
                "slug": slug,
                "fields": ["placement"],
                "placement": placement.to_value(),
                "via": "startup",
            }),
        },
    )
    .await?;
    tracing::warn!(
        tenant = slug,
        "APEX_TENANT adopted: the tenant is now stored as the apex tenant and the variable is \
         ignored from now on; unset it (a dev .env keeps it for the Vite dev server)"
    );
    Ok(())
}
