//! `client_secrets.managed`: the secret `oauth apply` registered from an
//! application's `client_secret_env` (#123). Apply replaces or deletes only
//! managed secrets; ones added through the management API or admin UI stay
//! `false` and are never touched by it.

use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261204_000024_managed_client_secrets"
    }
}

const UP: &str = r"
ALTER TABLE client_secrets ADD COLUMN managed boolean NOT NULL DEFAULT false;
";

const DOWN: &str = r"
ALTER TABLE client_secrets DROP COLUMN managed;
";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(UP).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(DOWN).await?;
        Ok(())
    }
}
