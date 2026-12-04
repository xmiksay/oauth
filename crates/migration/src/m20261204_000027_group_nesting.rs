//! Nested groups (#121): `group_nestings` holds group-in-group edges (the
//! member group is a member of the parent group). A table of its own rather
//! than a nullable `group_members.user_id`: user memberships carry their
//! source (`manual` / an IdP mapping's `idp_id`, `group_members_source_check`)
//! and group mappings only ever write those, so an edge can't come from a
//! mapping by construction, and the user-membership invariants stay as they
//! are. Cycles and the depth limit are checked by the writers
//! (`directory::nesting`), serialized per tenant by an advisory lock.

use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261204_000027_group_nesting"
    }
}

const UP: &str = r"
CREATE TABLE group_nestings (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    member_group_id uuid NOT NULL,
    managed boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, member_group_id),
    CONSTRAINT group_nestings_not_self CHECK (group_id <> member_group_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES groups (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, member_group_id) REFERENCES groups (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX group_nestings_member ON group_nestings (tenant_id, member_group_id);
";

const DOWN: &str = r"
DROP TABLE group_nestings;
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
