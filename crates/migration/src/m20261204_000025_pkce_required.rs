//! `applications.pkce_required` (#126): a confidential client may opt out of
//! PKCE for relying parties that don't send it; it still authenticates with
//! its secret at the token endpoint. Public clients always need PKCE, which
//! the CHECK enforces whatever the API lets through.

use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261204_000025_pkce_required"
    }
}

const UP: &str = r"
ALTER TABLE applications ADD COLUMN pkce_required boolean NOT NULL DEFAULT true
    CONSTRAINT applications_pkce_required_check
    CHECK (pkce_required OR client_type = 'confidential');
";

const DOWN: &str = r"
ALTER TABLE applications DROP COLUMN pkce_required;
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
