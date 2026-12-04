//! Tenant creation: the tenant row, its signing keys and built-in apps are
//! committed together or not at all.

use anyhow::{Context, bail};
use entity::{
    enums::{KeyStatus, SigningAlg},
    tenants,
};
use sea_orm::{
    ActiveValue::Set, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, TransactionSession,
};
use uuid::Uuid;

use super::{DirectoryError, builtin_apps, display_name, retired_slugs, slug, violates_unique};
use crate::{config::Config, keys};

pub struct NewTenant<'a> {
    pub slug: &'a str,
    pub display_name: &'a str,
}

/// Creates a regular tenant. Reserved slugs (incl. `system`, the
/// configured system slug and retired system slugs) are rejected.
pub async fn create_tenant(
    db: &impl crate::db::Transactional,
    config: &Config,
    new: NewTenant<'_>,
) -> Result<tenants::Model, DirectoryError> {
    slug::validate(new.slug, &config.system_tenant_slug)?;
    insert_provisioned(db, config, new, false).await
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
    keys: &TenantKeys,
) -> Result<tenants::Model, DirectoryError> {
    slug::validate(new.slug, &config.system_tenant_slug)?;
    insert_rows(conn, config, new, false, keys).await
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
    insert_provisioned(db, config, new, true).await
}

/// Callers validate the slug first.
async fn insert_provisioned(
    db: &impl crate::db::Transactional,
    config: &Config,
    new: NewTenant<'_>,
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
    let tenant = insert_rows(&txn, config, new, is_system, &keys).await?;
    txn.commit().await.context("committing tenant")?;
    Ok(tenant)
}

async fn insert_rows(
    conn: &impl ConnectionTrait,
    config: &Config,
    new: NewTenant<'_>,
    is_system: bool,
    keys: &TenantKeys,
) -> Result<tenants::Model, DirectoryError> {
    let display_name = display_name(new.display_name, "tenant")?;
    let row = tenants::ActiveModel {
        id: Set(Uuid::now_v7()),
        slug: Set(new.slug.to_owned()),
        display_name: Set(display_name),
        is_system: Set(is_system),
        // The UNIQUE key on it is what allows only one system tenant.
        system_slot: Set(is_system.then_some(true)),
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
    tracing::info!(tenant = %tenant.slug, is_system, "tenant created");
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

/// Startup check of `APEX_TENANT`: it must name an existing, enabled regular
/// tenant (the apex would otherwise serve nothing, or the system tenant).
pub async fn ensure_apex_tenant(
    conn: &impl ConnectionTrait,
    config: &Config,
) -> anyhow::Result<()> {
    let Some(slug) = config.apex_tenant.as_deref() else {
        return Ok(());
    };
    match find_tenant_by_slug(conn, slug).await? {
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
        Some(_) => Ok(()),
    }
}
