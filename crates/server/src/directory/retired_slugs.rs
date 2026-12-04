//! Slugs the system tenant gave up through a `SYSTEM_TENANT_RENAME`
//! (`retired_tenant_slugs`). Relying parties, bookmarks and upstream IdPs
//! still know the old host and issuer, so a regular tenant must never take
//! one: creating it is a 400, startup refuses one enabled and tenancy never
//! serves one. The system tenant itself may move back to a retired slug.
//!
//! The table is append-only and holds only the system tenant's slugs: this
//! module is its one writer (`retire`, which refuses any other tenant) and
//! nothing updates or deletes its rows. The FK to `tenants` has no cascade,
//! so the system tenant can't be deleted out from under its history.

use super::{DirectoryError, slug};
use anyhow::Context;
use entity::{retired_tenant_slugs, tenants};
use sea_orm::{
    ActiveValue::Set,
    ColumnTrait, Condition, ConnectionTrait, EntityTrait, QuerySelect,
    sea_query::{OnConflict, Query},
};

/// Records `slug` as given up by the system tenant `tenant`. A slug retired
/// again keeps its first row.
pub(super) async fn retire(
    conn: &impl ConnectionTrait,
    tenant: &tenants::Model,
    slug: &str,
) -> anyhow::Result<()> {
    may_retire(tenant)?;
    let row = retired_tenant_slugs::ActiveModel {
        slug: Set(slug.to_owned()),
        tenant_id: Set(tenant.id),
        system_slot: Set(true),
        ..Default::default()
    };
    retired_tenant_slugs::Entity::insert(row)
        .on_conflict(
            OnConflict::column(retired_tenant_slugs::Column::Slug)
                .do_nothing()
                .to_owned(),
        )
        .exec_without_returning(conn)
        .await
        .context("recording the retired tenant slug")?;
    Ok(())
}

/// Only the system tenant retires slugs (a regular tenant's old slug is
/// free to be taken again).
fn may_retire(tenant: &tenants::Model) -> anyhow::Result<()> {
    anyhow::ensure!(tenant.is_system, "only the system tenant retires slugs");
    Ok(())
}

/// 400 `reserved` when `slug` is a retired system tenant slug.
pub async fn ensure_not_retired(
    conn: &impl ConnectionTrait,
    slug: &str,
) -> Result<(), DirectoryError> {
    let found = retired_tenant_slugs::Entity::find_by_id(slug.to_owned())
        .one(conn)
        .await
        .context("looking up retired tenant slugs")?;
    match found {
        Some(_) => Err(slug::reserved(slug)),
        None => Ok(()),
    }
}

/// Every retired slug.
pub(super) async fn all(conn: &impl ConnectionTrait) -> anyhow::Result<Vec<String>> {
    retired_tenant_slugs::Entity::find()
        .select_only()
        .column(retired_tenant_slugs::Column::Slug)
        .into_tuple()
        .all(conn)
        .await
        .context("loading retired tenant slugs")
}

/// `tenants` filter: the system tenant, or a tenant whose slug was never
/// retired (one query per request instead of a second lookup).
pub fn servable() -> Condition {
    Condition::any()
        .add(tenants::Column::IsSystem.eq(true))
        .add(
            tenants::Column::Slug.not_in_subquery(
                Query::select()
                    .column(retired_tenant_slugs::Column::Slug)
                    .from(retired_tenant_slugs::Entity)
                    .to_owned(),
            ),
        )
}

#[cfg(test)]
mod tests {
    use sea_orm::{DbBackend, QueryFilter, QueryTrait};

    use super::*;

    #[test]
    fn servable_keeps_the_system_tenant_and_unretired_slugs() {
        let sql = tenants::Entity::find()
            .filter(tenants::Column::Slug.eq("x"))
            .filter(servable())
            .build(DbBackend::Postgres)
            .to_string();
        assert!(
            sql.contains(
                r#"WHERE "tenants"."slug" = 'x' AND ("tenants"."is_system" = TRUE OR "tenants"."slug" NOT IN (SELECT "slug" FROM "retired_tenant_slugs"))"#
            ),
            "{sql}"
        );
    }

    #[test]
    fn only_the_system_tenant_retires_slugs() {
        let now = chrono::Utc::now().fixed_offset();
        let mut tenant = tenants::Model {
            id: uuid::Uuid::now_v7(),
            slug: "login".into(),
            display_name: "System".into(),
            is_system: true,
            disabled: false,
            audit_retention_days: 90,
            mfa_policy: entity::enums::MfaPolicy::Optional,
            logout_revokes_refresh_tokens: true,
            allow_non_expiring_secrets: false,
            system_slot: Some(true),
            created_at: now,
            updated_at: now,
        };
        assert!(may_retire(&tenant).is_ok());
        tenant.is_system = false;
        tenant.system_slot = None;
        assert!(may_retire(&tenant).is_err());
    }
}
