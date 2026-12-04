//! `application_origins`: every web origin CORS allows for an app (its
//! explicit `web_origins`, plus for public clients its redirect URIs'
//! origins), so `cors::tenant_allows` finds the apps allowing an origin
//! with one indexed lookup instead of loading every app of the tenant.
//!
//! The rows are derived data, written by the application in the same
//! transaction as every app write (`cors::origins::sync`); the derivation
//! is Rust (`cors::effective_origins`), so this migration only creates the
//! table and the server fills it at startup (`cors::origins::reconcile_all`,
//! inside the migration transaction) for apps that existed before.

use sea_orm_migration::prelude::*;

use crate::cols::*;

pub struct Migration;

pub const NAME: &str = "m20261206_000002_application_origins";

impl MigrationName for Migration {
    fn name(&self) -> &str {
        NAME
    }
}

const TABLE: &str = "application_origins";

/// `cors::MAX_ORIGIN_LEN`.
const ORIGIN_LEN: u32 = 512;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        create(
            manager,
            vec![table()],
            // The FK's cascade and the per-app rewrite look rows up by app.
            vec![index(
                "application_origins_application",
                TABLE,
                &["tenant_id", "application_id"],
            )],
        )
        .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(TABLE).to_owned())
            .await
    }
}

// The primary key is the UNIQUE (tenant_id, origin, application_id); its
// leading (tenant_id, origin) columns are the CORS lookup's index.
fn table() -> TableCreateStatement {
    Table::create()
        .table(TABLE)
        .col(uuid("tenant_id"))
        .col(string("origin", ORIGIN_LEN))
        .col(uuid("application_id"))
        .primary_key(
            Index::create()
                .col("tenant_id")
                .col("origin")
                .col("application_id"),
        )
        .foreign_key(&mut tenant_ref(
            "application_origins_tenant_id_application_id_fkey",
            TABLE,
            "application_id",
            "applications",
        ))
        .to_owned()
}
