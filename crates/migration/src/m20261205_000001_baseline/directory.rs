//! Tenants and users (+ TOTP, recovery codes), the slugs the system tenant
//! retired.

use sea_orm_migration::prelude::*;

use super::cols::*;

pub async fn up(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    create(
        manager,
        vec![tenants(), users(), user_totp(), user_recovery_codes()],
        vec![index(
            "user_recovery_codes_user",
            "user_recovery_codes",
            &["tenant_id", "user_id"],
        )],
    )
    .await
}

// `system_slot` is TRUE on the system tenant and NULL elsewhere: a UNIQUE
// key ignores NULLs on every backend, so it allows one system tenant (a
// partial unique index on `is_system` would be Postgres-only). The slot
// CHECKs spell out `IS NOT NULL`: a comparison with NULL is unknown, which
// a CHECK lets pass.
fn tenants() -> TableCreateStatement {
    Table::create()
        .table("tenants")
        .col(id())
        .col(string("slug", 63))
        .col(text("display_name"))
        .col(boolean_default("is_system", false))
        .col(boolean_default("disabled", false))
        .col(integer_default("audit_retention_days", 90))
        .col(timestamp_now("created_at"))
        .col(timestamp_now("updated_at"))
        .col(string_default("mfa_policy", 16, "optional"))
        .col(boolean_default("logout_revokes_refresh_tokens", true))
        .col(boolean_default("allow_non_expiring_secrets", false))
        .col(ColumnDef::new("system_slot").boolean().null())
        .index(&mut unique("tenants_slug_key", &["slug"]))
        .index(&mut unique("tenants_single_system", &["system_slot"]))
        // The target of `retired_tenant_slugs`' system-only FK.
        .index(&mut unique(
            "tenants_id_system_slot_key",
            &["id", "system_slot"],
        ))
        .check(check(
            "tenants_audit_retention_days_check",
            Expr::col("audit_retention_days").gt(0),
        ))
        .check(check(
            "tenants_mfa_policy_check",
            one_of("mfa_policy", &["optional", "required"]),
        ))
        .check(check(
            "tenants_system_slot_check",
            Condition::any()
                .add(
                    Condition::all()
                        .add(Expr::col("is_system"))
                        .add(Expr::col("system_slot").is_not_null())
                        .add(Expr::col("system_slot").eq(true)),
                )
                .add(
                    Condition::all()
                        .add(Expr::col("is_system").not())
                        .add(Expr::col("system_slot").is_null()),
                ),
        ))
        .check(length_check("tenants_slug_check", "slug", 2, 63))
        .check(length_check(
            "tenants_display_name_check",
            "display_name",
            1,
            256,
        ))
        .to_owned()
}

// `email_key` is the application's case fold of `email` (`entity::fold`):
// a plain UNIQUE key gives case-insensitive uniqueness on every backend.
fn users() -> TableCreateStatement {
    Table::create()
        .table("users")
        .col(id())
        .col(uuid("tenant_id"))
        .col(string_default("user_type", 16, "member"))
        .col(text("email"))
        .col(boolean_default("email_verified", false))
        .col(text("display_name"))
        .col(text_null("password_hash"))
        .col(boolean_default("must_change_password", false))
        .col(boolean_default("disabled", false))
        .col(timestamp_now("created_at"))
        .col(timestamp_now("updated_at"))
        // Survives the sweep of expired devices: only a user who never
        // signed in gets no notice for their first device.
        .col(timestamp_null("first_device_at"))
        // Generated lazily at the first passkey registration.
        .col(ColumnDef::new("webauthn_handle").binary_len(32).null())
        .col(boolean_default("managed", false))
        .col(string("email_key", 512))
        .index(&mut unique("users_tenant_id_id_key", &["tenant_id", "id"]))
        .index(&mut unique(
            "users_tenant_email",
            &["tenant_id", "email_key"],
        ))
        .index(&mut unique(
            "users_tenant_webauthn_handle",
            &["tenant_id", "webauthn_handle"],
        ))
        .foreign_key(&mut tenant_fk("users", "users_tenant_id_fkey"))
        .check(check(
            "users_user_type_check",
            one_of("user_type", &["member", "guest"]),
        ))
        .check(length_check("users_email_check", "email", 3, 254))
        .check(length_check(
            "users_display_name_check",
            "display_name",
            1,
            256,
        ))
        .to_owned()
}

fn user_totp() -> TableCreateStatement {
    Table::create()
        .table("user_totp")
        .col(ColumnDef::new("user_id").uuid().not_null().primary_key())
        .col(uuid("tenant_id"))
        .col(blob("secret_enc"))
        .col(timestamp_now("created_at"))
        .col(timestamp_null("confirmed_at"))
        // TOTP replay protection: the last accepted 30 s time step.
        .col(ColumnDef::new("last_used_step").big_integer().null())
        .foreign_key(&mut tenant_ref(
            "user_totp_tenant_id_user_id_fkey",
            "user_totp",
            "user_id",
            "users",
        ))
        .to_owned()
}

fn user_recovery_codes() -> TableCreateStatement {
    Table::create()
        .table("user_recovery_codes")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("user_id"))
        .col(hash("code_hash"))
        .col(timestamp_null("used_at"))
        .col(timestamp_now("created_at"))
        .foreign_key(&mut tenant_ref(
            "user_recovery_codes_tenant_id_user_id_fkey",
            "user_recovery_codes",
            "user_id",
            "users",
        ))
        .to_owned()
}

/// Every slug the system tenant gave up through a `SYSTEM_TENANT_RENAME`
/// (#87): no regular tenant may take it. Only the system tenant's rows:
/// `(tenant_id, system_slot)` references `tenants (id, system_slot)` with
/// `system_slot` always TRUE, which only the system tenant carries. The FK
/// has no cascade, so the system tenant can't be deleted out from under its
/// history. Append-only by its one writer (`directory::retired_slugs`).
pub async fn retired_slugs(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    create(
        manager,
        vec![
            Table::create()
                .table("retired_tenant_slugs")
                .col(
                    ColumnDef::new("slug")
                        .string_len(63)
                        .not_null()
                        .primary_key(),
                )
                .col(uuid("tenant_id"))
                .col(timestamp_now("retired_at"))
                .col(boolean("system_slot"))
                .foreign_key(
                    ForeignKey::create()
                        .name("retired_tenant_slugs_tenant_id_fkey")
                        .from("retired_tenant_slugs", ("tenant_id", "system_slot"))
                        .to("tenants", ("id", "system_slot")),
                )
                .check(check(
                    "retired_tenant_slugs_system_slot_check",
                    Expr::col("system_slot").eq(true),
                ))
                .check(length_check(
                    "retired_tenant_slugs_slug_check",
                    "slug",
                    2,
                    63,
                ))
                .to_owned(),
        ],
        vec![index(
            "retired_tenant_slugs_tenant_idx",
            "retired_tenant_slugs",
            &["tenant_id"],
        )],
    )
    .await
}
