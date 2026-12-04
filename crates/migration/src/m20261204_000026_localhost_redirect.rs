//! `applications.allow_localhost_redirect` (#122): a public (native / CLI)
//! client may register plain-http `localhost` redirect URIs, with the
//! loopback rules of `127.0.0.1`, for tools that hard-code `localhost`.
//! RFC 8252 §8.3 discourages it (the name may resolve off-host), so it is
//! opt-in and, as the CHECK enforces, public clients only.

use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261204_000026_localhost_redirect"
    }
}

const UP: &str = r"
ALTER TABLE applications ADD COLUMN allow_localhost_redirect boolean NOT NULL DEFAULT false
    CONSTRAINT applications_allow_localhost_redirect_check
    CHECK (NOT allow_localhost_redirect OR client_type = 'public');
";

const DOWN: &str = r"
ALTER TABLE applications DROP COLUMN allow_localhost_redirect;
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
