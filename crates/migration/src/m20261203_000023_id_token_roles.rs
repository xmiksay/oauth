//! App roles in the ID token / userinfo (`id_token_roles`: none | assigned)
//! and `roles` as an OIDC scope.
//!
//! `roles` joins the OIDC scopes, which resource apps may not expose (stored
//! grants keep both kinds in one list, told apart by name). An existing
//! resource scope named `roles` (any case) is never renamed silently: the
//! migration aborts with the offending apps listed and leaves the fix to an
//! operator.

use sea_orm_migration::prelude::*;

pub struct Migration;

impl MigrationName for Migration {
    fn name(&self) -> &str {
        "m20261203_000023_id_token_roles"
    }
}

// The lock keeps a still-running older replica from adding such a scope
// between the check and the end of this transaction.
const UP: &str = r"
LOCK TABLE app_scopes IN SHARE MODE;

DO $$
DECLARE
    taken text;
BEGIN
    SELECT string_agg(format('tenant %s: app %s scope %L (%s)', t.slug, a.client_id, s.value, s.id),
                      '; ' ORDER BY t.slug, a.client_id)
    INTO taken
    FROM app_scopes s
    JOIN applications a ON a.id = s.application_id
    JOIN tenants t ON t.id = a.tenant_id
    WHERE lower(s.value) = 'roles';
    IF taken IS NOT NULL THEN
        RAISE EXCEPTION '`roles` is now an OIDC scope and cannot be a resource scope value, but these exist: %. '
            'Rename them (UPDATE app_scopes SET value = ''<new>'' WHERE id = ''<id>''), then start again', taken;
    END IF;
END
$$;

ALTER TABLE applications ADD COLUMN id_token_roles text NOT NULL DEFAULT 'none'
    CONSTRAINT applications_id_token_roles_check CHECK (id_token_roles IN ('none', 'assigned'));
";

const DOWN: &str = r"
ALTER TABLE applications DROP COLUMN id_token_roles;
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
