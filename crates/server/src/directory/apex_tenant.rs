//! `APEX_TENANT`, adopted once: the tenant served on the apex is the one
//! whose stored placement is `apex`; the variable only names the tenant to
//! give that placement when none has it yet (deployments from before
//! placements existed).

use anyhow::{Context, bail};
use entity::{enums::TenantPlacement, tenants};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter,
};

use crate::{
    config::Config,
    db::lock::{LockRows, RowLock},
};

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
    // Locked like the tenants API's PATCH: a concurrent disable either
    // commits first (seen below, refused) or sees the adopted placement.
    let named = tenants::Entity::find()
        .filter(tenants::Column::Slug.eq(slug))
        .lock_rows(conn.get_database_backend(), RowLock::NoKeyUpdate)
        .one(conn)
        .await
        .context("locking the APEX_TENANT tenant")?;
    let tenant = match named {
        None => bail!(
            "APEX_TENANT `{slug}`: no such tenant. Create it on the system tenant's admin \
             center (with APEX_TENANT unset), then set APEX_TENANT"
        ),
        Some(t) if t.is_system => {
            bail!("APEX_TENANT `{slug}` is the system tenant, which can't be served on the apex")
        }
        Some(t) if t.disabled => bail!(
            "APEX_TENANT `{slug}` is disabled; enable it (with APEX_TENANT unset) or unset \
             APEX_TENANT"
        ),
        Some(t) if t.placement != TenantPlacement::Subdomain => bail!(
            "APEX_TENANT `{slug}` is not a subdomain tenant, only one can be adopted; \
             unset APEX_TENANT"
        ),
        Some(t) => t,
    };
    let placement = TenantPlacement::Apex;
    let mut row: tenants::ActiveModel = tenant.into();
    row.placement = Set(placement);
    row.apex_slot = Set(placement.apex_slot());
    row.custom_slot = Set(placement.custom_slot(None));
    row.updated_at = Set(chrono::Utc::now().fixed_offset());
    row.update(conn).await.context("adopting the apex tenant")?;
    tracing::warn!(
        tenant = slug,
        "APEX_TENANT adopted: the tenant is now stored as the apex tenant and the variable is \
         ignored from now on; unset it (a dev .env keeps it for the Vite dev server)"
    );
    Ok(())
}
