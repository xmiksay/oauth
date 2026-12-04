//! Device authorization grant (RFC 8628): pending device authorizations.

use sea_orm_migration::prelude::*;

use super::cols::*;

pub async fn up(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    create(
        manager,
        vec![device_authorizations()],
        vec![
            index(
                "device_authorizations_expires",
                "device_authorizations",
                &["expires_at"],
            ),
            // FK cascades from applications and users.
            index(
                "device_authorizations_app",
                "device_authorizations",
                &["tenant_id", "application_id"],
            ),
            index(
                "device_authorizations_resource",
                "device_authorizations",
                &["tenant_id", "resource_application_id"],
            ),
            index(
                "device_authorizations_user",
                "device_authorizations",
                &["tenant_id", "user_id"],
            ),
        ],
    )
    .await
}

// Both codes are stored as SHA-256 only; the short user code must be unique
// among a tenant's rows. A row is `pending` until a signed-in user approves
// or denies it (`user_id` = who decided), and an approved row is redeemed at
// most once (`consumed_at`). `interval_secs` grows with every `slow_down`.
//
// `approved_session_id` names the browser session that approved the row. A
// plain column like the token tables' `session_id`: redemption locks that
// session by (tenant_id, id) and refuses the row once it has ended
// (`device_flow::lock_approving_session`).
fn device_authorizations() -> TableCreateStatement {
    let pending = || Expr::col("status").eq("pending");
    let not_pending = || Expr::col("status").ne("pending");
    Table::create()
        .table("device_authorizations")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("application_id"))
        .col(hash("device_code_hash"))
        .col(hash("user_code_hash"))
        .col(json("scopes"))
        .col(uuid_null("resource_application_id"))
        .col(string_default("status", 16, "pending"))
        .col(uuid_null("user_id"))
        .col(json("amr"))
        .col(timestamp_null("auth_time"))
        .col(integer("interval_secs"))
        .col(timestamp_null("last_polled_at"))
        .col(timestamp_now("created_at"))
        .col(timestamp("expires_at"))
        .col(timestamp_null("decided_at"))
        .col(timestamp_null("consumed_at"))
        .col(uuid_null("approved_session_id"))
        .index(&mut unique(
            "device_authorizations_device_code_hash_key",
            &["device_code_hash"],
        ))
        .index(&mut unique(
            "device_authorizations_tenant_id_user_code_hash_key",
            &["tenant_id", "user_code_hash"],
        ))
        .foreign_key(&mut tenant_ref(
            "device_authorizations_tenant_id_application_id_fkey",
            "device_authorizations",
            "application_id",
            "applications",
        ))
        .foreign_key(&mut tenant_ref(
            "device_authorizations_tenant_id_resource_application_id_fkey",
            "device_authorizations",
            "resource_application_id",
            "applications",
        ))
        .foreign_key(&mut tenant_ref(
            "device_authorizations_tenant_id_user_id_fkey",
            "device_authorizations",
            "user_id",
            "users",
        ))
        .check(check(
            "device_authorizations_status_check",
            one_of("status", &["pending", "approved", "denied"]),
        ))
        .check(check(
            "device_authorizations_interval_secs_check",
            Expr::col("interval_secs").between(1, 60),
        ))
        .check(check(
            "device_authorizations_check",
            Condition::any()
                .add(
                    Condition::all()
                        .add(pending())
                        .add(Expr::col("user_id").is_null()),
                )
                .add(
                    Condition::all()
                        .add(not_pending())
                        .add(Expr::col("user_id").is_not_null()),
                ),
        ))
        .check(check(
            "device_authorizations_check1",
            Condition::any()
                .add(
                    Condition::all()
                        .add(pending())
                        .add(Expr::col("decided_at").is_null()),
                )
                .add(
                    Condition::all()
                        .add(not_pending())
                        .add(Expr::col("decided_at").is_not_null()),
                ),
        ))
        .check(check(
            "device_authorizations_check2",
            Condition::any()
                .add(Expr::col("status").ne("approved"))
                .add(Expr::col("auth_time").is_not_null()),
        ))
        .check(check(
            "device_authorizations_check3",
            Condition::any()
                .add(Expr::col("consumed_at").is_null())
                .add(Expr::col("status").eq("approved")),
        ))
        .check(check(
            "device_authorizations_approved_session_only_approved",
            Condition::any()
                .add(Expr::col("approved_session_id").is_null())
                .add(Expr::col("status").eq("approved")),
        ))
        .to_owned()
}
