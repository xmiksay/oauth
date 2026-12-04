//! Groups, their user members and group-in-group edges, directory roles.

use sea_orm_migration::prelude::*;

use crate::cols::*;

pub async fn up(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    create(
        manager,
        vec![
            groups(),
            group_members(),
            group_nestings(),
            directory_role_assignments(),
        ],
        vec![
            index(
                "group_members_user",
                "group_members",
                &["tenant_id", "user_id"],
            ),
            index(
                "group_members_idp",
                "group_members",
                &["tenant_id", "idp_id", "user_id"],
            ),
            index(
                "group_nestings_member",
                "group_nestings",
                &["tenant_id", "member_group_id"],
            ),
        ],
    )
    .await
}

// Names are unique per tenant case-insensitively (they appear in the
// `groups` claim): `display_name_key` is the application's case fold.
fn groups() -> TableCreateStatement {
    Table::create()
        .table("groups")
        .col(id())
        .col(uuid("tenant_id"))
        .col(text("display_name"))
        .col(text_null("description"))
        .col(timestamp_now("created_at"))
        .col(timestamp_now("updated_at"))
        .col(boolean_default("managed", false))
        .col(string("display_name_key", 512))
        .index(&mut unique("groups_tenant_id_id_key", &["tenant_id", "id"]))
        .index(&mut unique(
            "groups_tenant_display_name_key",
            &["tenant_id", "display_name_key"],
        ))
        .foreign_key(&mut tenant_fk("groups", "groups_tenant_id_fkey"))
        .check(length_check(
            "groups_display_name_check",
            "display_name",
            1,
            256,
        ))
        .to_owned()
}

// A membership comes from an administrator (`manual`) and/or the group
// mappings of IdP `idp_id`; a sign-in only adds or removes rows its own
// provider owns. The IdP FK has no action: deleting or repointing a
// provider first drops the rows it owns and unmarks manual ones
// (`federation::group_map::drop_owned`).
fn group_members() -> TableCreateStatement {
    Table::create()
        .table("group_members")
        .col(uuid("tenant_id"))
        .col(uuid("group_id"))
        .col(uuid("user_id"))
        .col(timestamp_now("created_at"))
        .col(boolean_default("manual", true))
        .col(uuid_null("idp_id"))
        .col(boolean_default("managed", false))
        .primary_key(Index::create().col("group_id").col("user_id"))
        .foreign_key(&mut tenant_ref(
            "group_members_tenant_id_group_id_fkey",
            "group_members",
            "group_id",
            "groups",
        ))
        .foreign_key(&mut tenant_ref(
            "group_members_tenant_id_user_id_fkey",
            "group_members",
            "user_id",
            "users",
        ))
        .foreign_key(
            ForeignKey::create()
                .name("group_members_idp_fk")
                .from("group_members", ("tenant_id", "idp_id"))
                .to("identity_providers", ("tenant_id", "id")),
        )
        .check(check(
            "group_members_source_check",
            Condition::any()
                .add(Expr::col("manual"))
                .add(Expr::col("idp_id").is_not_null()),
        ))
        .to_owned()
}

// Group-in-group edges (#121): the member group is a member of the parent.
// Cycles and the depth limit are checked by the writers
// (`directory::nesting`).
fn group_nestings() -> TableCreateStatement {
    Table::create()
        .table("group_nestings")
        .col(uuid("tenant_id"))
        .col(uuid("group_id"))
        .col(uuid("member_group_id"))
        .col(boolean_default("managed", false))
        .col(timestamp_now("created_at"))
        .primary_key(Index::create().col("group_id").col("member_group_id"))
        .foreign_key(&mut tenant_ref(
            "group_nestings_tenant_id_group_id_fkey",
            "group_nestings",
            "group_id",
            "groups",
        ))
        .foreign_key(&mut tenant_ref(
            "group_nestings_tenant_id_member_group_id_fkey",
            "group_nestings",
            "member_group_id",
            "groups",
        ))
        .check(check(
            "group_nestings_not_self",
            Expr::col("group_id").ne(Expr::col("member_group_id")),
        ))
        .to_owned()
}

fn directory_role_assignments() -> TableCreateStatement {
    Table::create()
        .table("directory_role_assignments")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("user_id"))
        .col(string("role", 32))
        .col(timestamp_now("created_at"))
        .col(boolean_default("managed", false))
        .index(&mut unique(
            "directory_role_assignments_tenant_id_user_id_role_key",
            &["tenant_id", "user_id", "role"],
        ))
        .foreign_key(&mut tenant_ref(
            "directory_role_assignments_tenant_id_user_id_fkey",
            "directory_role_assignments",
            "user_id",
            "users",
        ))
        .check(check(
            "directory_role_assignments_role_check",
            one_of("role", &["GlobalAdmin", "ApplicationAdmin", "UserAdmin"]),
        ))
        .to_owned()
}
