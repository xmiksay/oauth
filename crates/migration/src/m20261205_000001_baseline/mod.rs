//! The 0.4.0 baseline: the whole schema of 0.3.0's 27 migrations, redesigned
//! to be dialect-neutral (sea-query builders only). A 0.3.0 Postgres
//! database is brought to exactly this schema by the operator script
//! `docs/upgrade/0.4.0-postgres.sql`, which records this migration as
//! applied.
//!
//! Areas are created in foreign-key dependency order: no constraint is ever
//! added to an existing table (SQLite can't).

use sea_orm_migration::prelude::*;

mod applications;
mod audit;
mod cols;
mod device;
mod directory;
mod federation;
mod grants;
mod groups;
mod notify;
mod oidc;
mod signing_keys;
mod webauthn;

pub struct Migration;

pub const NAME: &str = "m20261205_000001_baseline";

impl MigrationName for Migration {
    fn name(&self) -> &str {
        NAME
    }
}

/// Every table, children before parents (the drop order).
const TABLES: &[&str] = &[
    "retired_tenant_slugs",
    "device_authorizations",
    "idp_group_mappings",
    "federation_states",
    "user_identities",
    "telegram_otps",
    "telegram_link_codes",
    "telegram_links",
    "webauthn_challenges",
    "webauthn_credentials",
    "notification_prefs",
    "known_devices",
    "email_tokens",
    "outbox",
    "audit_events",
    "rate_limit_buckets",
    "opaque_access_tokens",
    "refresh_tokens",
    "authorization_codes",
    "login_transactions",
    "session_clients",
    "sessions",
    "signing_keys",
    "consent_grants",
    "app_role_assignments",
    "app_required_permissions",
    "app_roles",
    "app_scopes",
    "client_secrets",
    "applications",
    "directory_role_assignments",
    "group_nestings",
    "group_members",
    "groups",
    "identity_providers",
    "user_recovery_codes",
    "user_totp",
    "users",
    "tenants",
];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        directory::up(manager).await?;
        federation::providers(manager).await?;
        groups::up(manager).await?;
        applications::up(manager).await?;
        grants::up(manager).await?;
        signing_keys::up(manager).await?;
        oidc::up(manager).await?;
        audit::up(manager).await?;
        notify::up(manager).await?;
        webauthn::up(manager).await?;
        federation::up(manager).await?;
        device::up(manager).await?;
        directory::retired_slugs(manager).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in TABLES {
            manager
                .drop_table(Table::drop().table(*table).to_owned())
                .await?;
        }
        Ok(())
    }
}
