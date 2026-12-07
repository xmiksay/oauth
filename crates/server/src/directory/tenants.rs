//! Tenant creation: the tenant row, its signing keys and built-in apps are
//! committed together or not at all.

use anyhow::Context;
use entity::{
    enums::{KeyStatus, SigningAlg, TenantPlacement},
    tenants,
};
use sea_orm::{
    ActiveEnum, ActiveValue::Set, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter,
    TransactionSession,
};
use uuid::Uuid;

use super::{DirectoryError, builtin_apps, display_name, retired_slugs, slug, violates_unique};
use crate::{config::Config, keys};

pub struct NewTenant<'a> {
    pub slug: &'a str,
    pub display_name: &'a str,
}

/// Placements a tenant can be created with (`apex` only comes from the
/// startup `APEX_TENANT` adoption; custom hosts are not served yet).
pub const CREATABLE_PLACEMENTS: [TenantPlacement; 2] =
    [TenantPlacement::Subdomain, TenantPlacement::ApexRealm];

/// A new tenant's placement from its wire name (tenants API, bootstrap).
pub fn parse_placement(raw: &str) -> Result<TenantPlacement, DirectoryError> {
    CREATABLE_PLACEMENTS
        .into_iter()
        .find(|p| p.to_value() == raw)
        .ok_or_else(|| {
            DirectoryError::Invalid("placement must be one of: subdomain, apex_realm".into())
        })
}

/// Creates a regular tenant on its subdomain. Reserved slugs (incl.
/// `system`, the configured system slug and retired system slugs) are
/// rejected.
pub async fn create_tenant(
    db: &impl crate::db::Transactional,
    config: &Config,
    new: NewTenant<'_>,
) -> Result<tenants::Model, DirectoryError> {
    create_tenant_placed(db, config, new, TenantPlacement::Subdomain).await
}

/// [`create_tenant`] placed `placement` (one of [`CREATABLE_PLACEMENTS`]).
pub async fn create_tenant_placed(
    db: &impl crate::db::Transactional,
    config: &Config,
    new: NewTenant<'_>,
    placement: TenantPlacement,
) -> Result<tenants::Model, DirectoryError> {
    slug::validate(new.slug, &config.system_tenant_slug)?;
    insert_provisioned(db, config, new, placement, false).await
}

/// A new tenant's signing keys, generated ahead of its transaction.
pub struct TenantKeys {
    rs256: keys::GeneratedKey,
    es256: keys::GeneratedKey,
}

/// RSA keygen is slow: callers generate the keys BEFORE opening the
/// transaction [`insert_tenant`] runs in, so no pooled connection or row
/// lock is held meanwhile.
pub async fn generate_tenant_keys() -> anyhow::Result<TenantKeys> {
    Ok(TenantKeys {
        rs256: keys::generate(SigningAlg::Rs256).await?,
        es256: keys::generate(SigningAlg::Es256).await?,
    })
}

/// Inserts a regular tenant with its keys and built-in apps on `conn` (the
/// caller's transaction, which may add more — e.g. the first admin).
pub async fn insert_tenant(
    conn: &impl ConnectionTrait,
    config: &Config,
    new: NewTenant<'_>,
    placement: TenantPlacement,
    keys: &TenantKeys,
) -> Result<tenants::Model, DirectoryError> {
    slug::validate(new.slug, &config.system_tenant_slug)?;
    insert_rows(conn, config, new, placement, false, keys).await
}

/// Creates the system tenant (slug `SYSTEM_TENANT_SLUG`); only
/// `oauth bootstrap` calls this.
pub(crate) async fn create_system_tenant(
    db: &impl crate::db::Transactional,
    config: &Config,
) -> Result<tenants::Model, DirectoryError> {
    let new = NewTenant {
        slug: &config.system_tenant_slug,
        display_name: "System",
    };
    // Not `validate`: the system slug is reserved precisely so that nobody
    // but this path can take it.
    slug::validate_system(new.slug)?;
    // Always on its subdomain: `Config::system_tenant_base_url` relies on it.
    insert_provisioned(db, config, new, TenantPlacement::Subdomain, true).await
}

/// Callers validate the slug first.
async fn insert_provisioned(
    db: &impl crate::db::Transactional,
    config: &Config,
    new: NewTenant<'_>,
    placement: TenantPlacement,
    is_system: bool,
) -> Result<tenants::Model, DirectoryError> {
    // Validate before the slow key generation.
    display_name(new.display_name, "tenant")?;
    // Generate before opening the (nested) transaction: RSA keygen is slow and
    // must not hold row locks or a pooled connection. Deliberate exception:
    // `oauth bootstrap` calls this inside its own transaction holding the
    // bootstrap advisory lock — acceptable for a one-shot CLI, and that lock
    // is exactly what serializes concurrent bootstraps.
    let keys = generate_tenant_keys().await?;
    let txn = crate::db::begin(db)
        .await
        .context("starting tenant transaction")?;
    let tenant = insert_rows(&txn, config, new, placement, is_system, &keys).await?;
    txn.commit().await.context("committing tenant")?;
    Ok(tenant)
}

async fn insert_rows(
    conn: &impl ConnectionTrait,
    config: &Config,
    new: NewTenant<'_>,
    placement: TenantPlacement,
    is_system: bool,
    keys: &TenantKeys,
) -> Result<tenants::Model, DirectoryError> {
    let display_name = display_name(new.display_name, "tenant")?;
    if !CREATABLE_PLACEMENTS.contains(&placement) || (is_system && placement.is_realm()) {
        return Err(DirectoryError::Invalid(
            "a tenant can't be created with this placement".into(),
        ));
    }
    let row = tenants::ActiveModel {
        id: Set(Uuid::now_v7()),
        slug: Set(new.slug.to_owned()),
        display_name: Set(display_name),
        is_system: Set(is_system),
        // The UNIQUE key on it is what allows only one system tenant.
        system_slot: Set(is_system.then_some(true)),
        placement: Set(placement),
        host: Set(None),
        // The schema leaves these ties to the placement to the application.
        apex_slot: Set(placement.apex_slot()),
        custom_slot: Set(placement.custom_slot(None)),
        disabled: Set(false),
        ..Default::default()
    };
    let tenant = tenants::Entity::insert(row)
        .exec_with_returning(conn)
        .await
        .map_err(|err| {
            if violates_unique(&err, &crate::db::errors::TENANTS_SLUG) {
                DirectoryError::SlugTaken(new.slug.to_owned())
            } else {
                anyhow::Error::new(err).context("inserting tenant").into()
            }
        })?;
    if !is_system {
        // After the insert, not before: a concurrent rename away from this
        // slug holds it on the system row, so the insert waits for that
        // commit and this (READ COMMITTED) lookup then sees its retirement.
        retired_slugs::ensure_not_retired(conn, new.slug).await?;
    }
    for key in [&keys.rs256, &keys.es256] {
        keys::insert(conn, &config.master_key, tenant.id, key, KeyStatus::Active).await?;
    }
    builtin_apps::provision(conn, config, &tenant).await?;
    tracing::info!(tenant = %tenant.slug, is_system, placement = ?placement, "tenant created");
    Ok(tenant)
}

pub async fn find_tenant_by_slug(
    conn: &impl ConnectionTrait,
    slug: &str,
) -> anyhow::Result<Option<tenants::Model>> {
    tenants::Entity::find()
        .filter(tenants::Column::Slug.eq(slug))
        .one(conn)
        .await
        .context("looking up tenant")
}

/// Slugs of enabled regular tenants that today's rules reject (created
/// before the slug became a DNS label: `www`, `ab-`, `xn--…`, or before
/// renamed system slugs were retired). They would still be served on their
/// host, so startup refuses to run with them.
pub async fn invalid_enabled_slugs(
    conn: &impl ConnectionTrait,
    system_slug: &str,
) -> anyhow::Result<Vec<String>> {
    let rows = tenants::Entity::find()
        .filter(tenants::Column::IsSystem.eq(false))
        .filter(tenants::Column::Disabled.eq(false))
        .all(conn)
        .await
        .context("loading tenants")?;
    let retired = retired_slugs::all(conn).await?;
    Ok(rows
        .into_iter()
        .map(|t| t.slug)
        .filter(|s| slug::validate(s, system_slug).is_err() || retired.contains(s))
        .collect())
}

pub async fn find_system_tenant(
    conn: &impl ConnectionTrait,
) -> anyhow::Result<Option<tenants::Model>> {
    tenants::Entity::find()
        .filter(tenants::Column::IsSystem.eq(true))
        .one(conn)
        .await
        .context("looking up system tenant")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_creatable_placements_parse() {
        assert_eq!(
            parse_placement("subdomain").unwrap(),
            TenantPlacement::Subdomain
        );
        assert_eq!(
            parse_placement("apex_realm").unwrap(),
            TenantPlacement::ApexRealm
        );
        for raw in ["apex", "custom", "custom_realm", "", "Subdomain"] {
            assert!(parse_placement(raw).is_err(), "{raw}");
        }
    }
}
