//! The tenant `oauth bootstrap` works on: the system tenant, or a regular
//! one (`--tenant`) created when missing at its `--tenant-placement` /
//! `--tenant-host`.

use entity::{enums::TenantPlacement, tenants};
use sea_orm::{ActiveEnum, DatabaseTransaction};
use serde_json::json;

use super::TenantOptions;
use crate::{
    audit::{self, Actor, EventType, Target},
    config::Config,
    directory::{self, NewTenant, TenantAddress},
};

/// The tenant and whether this run created it. An existing tenant placed
/// otherwise than asked is refused: placements and hosts are fixed.
pub(super) async fn ensure(
    txn: &DatabaseTransaction,
    config: &Config,
    wanted: Option<&TenantOptions>,
) -> anyhow::Result<(tenants::Model, bool)> {
    let Some(wanted) = wanted else {
        return Ok(match directory::find_system_tenant(txn).await? {
            Some(tenant) => (tenant, false),
            None => (directory::create_system_tenant(txn, config).await?, true),
        });
    };
    if let Some(tenant) = directory::find_tenant_by_slug(txn, &wanted.slug).await? {
        if let Some(placement) = wanted.placement
            && placement != tenant.placement
        {
            anyhow::bail!(
                "tenant `{}` is placed {:?}, not {placement:?}; a placement can't be changed",
                tenant.slug,
                tenant.placement
            );
        }
        if let Some(host) = &wanted.host
            && tenant.host.as_ref() != Some(host)
        {
            anyhow::bail!(
                "tenant `{}` is not on host `{host}`; a tenant's host can't be changed",
                tenant.slug
            );
        }
        return Ok((tenant, false));
    }
    let placement = wanted.placement.unwrap_or(TenantPlacement::Subdomain);
    let address = TenantAddress::new(&config.public_url, placement, wanted.host.as_deref())?;
    let name = wanted.display_name.as_deref().unwrap_or(&wanted.slug);
    let new = NewTenant {
        slug: &wanted.slug,
        display_name: name,
    };
    // Key generation under the bootstrap lock: acceptable for a one-shot CLI.
    let keys = directory::generate_tenant_keys().await?;
    let tenant = directory::insert_tenant(txn, config, new, &address, &keys).await?;
    // Like `POST /api/v1/tenants`, but in the new tenant's own log: there
    // may be no system tenant to record it in.
    audit::record(
        txn,
        audit::Event {
            tenant_id: tenant.id,
            actor: Actor::System,
            event_type: EventType::TenantCreate,
            target: Some(Target::Tenant(tenant.id)),
            outcome: entity::enums::Outcome::Success,
            ip: None,
            details: json!({
                "slug": tenant.slug,
                "placement": tenant.placement.to_value(),
                "host": tenant.host,
            }),
        },
    )
    .await?;
    Ok((tenant, true))
}
