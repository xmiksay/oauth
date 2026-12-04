//! What client apps ask for (required permissions), who holds app roles
//! (role assignments) and consent grants.

use sea_orm_migration::prelude::*;

use crate::cols::*;

pub async fn up(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    create(
        manager,
        vec![
            app_required_permissions(),
            app_role_assignments(),
            consent_grants(),
        ],
        vec![
            index(
                "app_required_permissions_resource",
                "app_required_permissions",
                &["tenant_id", "resource_application_id"],
            ),
            index(
                "app_required_permissions_scope",
                "app_required_permissions",
                &["scope_id"],
            ),
            index(
                "app_required_permissions_role",
                "app_required_permissions",
                &["app_role_id"],
            ),
            index(
                "app_role_assignments_resource",
                "app_role_assignments",
                &["tenant_id", "resource_application_id"],
            ),
            index(
                "app_role_assignments_user",
                "app_role_assignments",
                &["tenant_id", "user_id"],
            ),
            index(
                "app_role_assignments_group",
                "app_role_assignments",
                &["tenant_id", "group_id"],
            ),
            index(
                "app_role_assignments_client",
                "app_role_assignments",
                &["tenant_id", "client_application_id"],
            ),
            index(
                "consent_grants_resource",
                "consent_grants",
                &["tenant_id", "resource_application_id"],
            ),
            index(
                "consent_grants_user",
                "consent_grants",
                &["tenant_id", "user_id"],
            ),
        ],
    )
    .await
}

/// Exactly one of `cols` is not NULL.
fn exactly_one(cols: &[&'static str]) -> Condition {
    let mut any = Condition::any();
    for set in cols {
        let mut all = Condition::all();
        for col in cols {
            all = all.add(if col == set {
                Expr::col(*col).is_not_null()
            } else {
                Expr::col(*col).is_null()
            });
        }
        any = any.add(all);
    }
    any
}

// A delegated scope XOR an application role. One UNIQUE key per kind: with
// the other column NULL (distinct in a UNIQUE key on every backend) each
// covers exactly its own rows. The scope / role FKs are MATCH SIMPLE:
// skipped when the member is NULL.
fn app_required_permissions() -> TableCreateStatement {
    Table::create()
        .table("app_required_permissions")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("application_id"))
        .col(uuid("resource_application_id"))
        .col(uuid_null("scope_id"))
        .col(uuid_null("app_role_id"))
        .col(timestamp_now("created_at"))
        .col(boolean_default("managed", false))
        .index(&mut unique(
            "app_required_permissions_scope_key",
            &["application_id", "scope_id"],
        ))
        .index(&mut unique(
            "app_required_permissions_role_key",
            &["application_id", "app_role_id"],
        ))
        .foreign_key(&mut tenant_ref(
            "app_required_permissions_tenant_id_application_id_fkey",
            "app_required_permissions",
            "application_id",
            "applications",
        ))
        .foreign_key(&mut tenant_ref(
            "app_required_permissions_tenant_id_resource_application_id_fkey",
            "app_required_permissions",
            "resource_application_id",
            "applications",
        ))
        .foreign_key(&mut fk(
            "app_required_permissions_resource_application_id_scope_id_fkey",
            "app_required_permissions",
            ("resource_application_id", "scope_id"),
            "app_scopes",
            ("application_id", "id"),
        ))
        .foreign_key(&mut fk(
            "app_required_permissions_resource_application_id_app_role__fkey",
            "app_required_permissions",
            ("resource_application_id", "app_role_id"),
            "app_roles",
            ("application_id", "id"),
        ))
        .check(check(
            "app_required_permissions_check",
            exactly_one(&["scope_id", "app_role_id"]),
        ))
        .to_owned()
}

// The principal is exactly one of user / group / client application:
// separate FK columns (not type + id) so deleting a principal cascades, and
// one UNIQUE key per principal kind.
fn app_role_assignments() -> TableCreateStatement {
    Table::create()
        .table("app_role_assignments")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("resource_application_id"))
        .col(uuid("app_role_id"))
        .col(uuid_null("user_id"))
        .col(uuid_null("group_id"))
        .col(uuid_null("client_application_id"))
        .col(timestamp_now("created_at"))
        .col(boolean_default("managed", false))
        .index(&mut unique(
            "app_role_assignments_user_key",
            &["app_role_id", "user_id"],
        ))
        .index(&mut unique(
            "app_role_assignments_group_key",
            &["app_role_id", "group_id"],
        ))
        .index(&mut unique(
            "app_role_assignments_client_key",
            &["app_role_id", "client_application_id"],
        ))
        .foreign_key(&mut tenant_ref(
            "app_role_assignments_tenant_id_resource_application_id_fkey",
            "app_role_assignments",
            "resource_application_id",
            "applications",
        ))
        .foreign_key(&mut fk(
            "app_role_assignments_resource_application_id_app_role_id_fkey",
            "app_role_assignments",
            ("resource_application_id", "app_role_id"),
            "app_roles",
            ("application_id", "id"),
        ))
        .foreign_key(&mut tenant_ref(
            "app_role_assignments_tenant_id_user_id_fkey",
            "app_role_assignments",
            "user_id",
            "users",
        ))
        .foreign_key(&mut tenant_ref(
            "app_role_assignments_tenant_id_group_id_fkey",
            "app_role_assignments",
            "group_id",
            "groups",
        ))
        .foreign_key(&mut tenant_ref(
            "app_role_assignments_tenant_id_client_application_id_fkey",
            "app_role_assignments",
            "client_application_id",
            "applications",
        ))
        .check(check(
            "app_role_assignments_check",
            exactly_one(&["user_id", "group_id", "client_application_id"]),
        ))
        .to_owned()
}

// `user_id` NULL = admin consent on behalf of every user of the tenant.
// `admin_grant` is TRUE exactly on that row (NULL on user grants), so the
// UNIQUE key on it allows one admin grant per (client, resource) while the
// other key covers the user grants.
fn consent_grants() -> TableCreateStatement {
    Table::create()
        .table("consent_grants")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("client_application_id"))
        .col(uuid("resource_application_id"))
        .col(uuid_null("user_id"))
        .col(json("scopes"))
        .col(timestamp_now("created_at"))
        .col(timestamp_now("updated_at"))
        .col(boolean_default("managed", false))
        .col(ColumnDef::new("admin_grant").boolean().null())
        .index(&mut unique(
            "consent_grants_user_key",
            &[
                "client_application_id",
                "resource_application_id",
                "user_id",
            ],
        ))
        .index(&mut unique(
            "consent_grants_admin_key",
            &[
                "client_application_id",
                "resource_application_id",
                "admin_grant",
            ],
        ))
        .foreign_key(&mut tenant_ref(
            "consent_grants_tenant_id_client_application_id_fkey",
            "consent_grants",
            "client_application_id",
            "applications",
        ))
        .foreign_key(&mut tenant_ref(
            "consent_grants_tenant_id_resource_application_id_fkey",
            "consent_grants",
            "resource_application_id",
            "applications",
        ))
        .foreign_key(&mut tenant_ref(
            "consent_grants_tenant_id_user_id_fkey",
            "consent_grants",
            "user_id",
            "users",
        ))
        .check(check(
            "consent_grants_admin_grant_check",
            Condition::any()
                .add(
                    Condition::all()
                        .add(Expr::col("user_id").is_null())
                        .add(Expr::col("admin_grant").is_not_null())
                        .add(Expr::col("admin_grant").eq(true)),
                )
                .add(
                    Condition::all()
                        .add(Expr::col("user_id").is_not_null())
                        .add(Expr::col("admin_grant").is_null()),
                ),
        ))
        .to_owned()
}
