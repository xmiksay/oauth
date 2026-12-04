//! The delivery outbox (email, Telegram, back-channel logout), email link
//! tokens, known sign-in devices and notification preferences.

use sea_orm_migration::prelude::*;

use super::cols::*;

pub async fn up(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    create(
        manager,
        vec![
            outbox(),
            email_tokens(),
            known_devices(),
            notification_prefs(),
        ],
        vec![
            index("outbox_due", "outbox", &["channel", "next_attempt_at"]),
            index("outbox_expires", "outbox", &["expires_at"]),
            index(
                "email_tokens_user",
                "email_tokens",
                &["tenant_id", "user_id", "purpose"],
            ),
            index("email_tokens_expires", "email_tokens", &["expires_at"]),
            index("known_devices_expires", "known_devices", &["expires_at"]),
        ],
    )
    .await
}

// `kind` / `last_error` are fixed lowercase identifiers set by the code;
// `body_enc` is NULL once sent or dead: a delivered body (with its link
// token) isn't kept.
fn outbox() -> TableCreateStatement {
    Table::create()
        .table("outbox")
        .col(id())
        .col(uuid("tenant_id"))
        .col(string("channel", 16))
        .col(text("recipient"))
        .col(text("kind"))
        .col(text("subject"))
        .col(blob_null("body_enc"))
        .col(integer_default("attempts", 0))
        .col(timestamp_now("next_attempt_at"))
        .col(text_null("last_error"))
        .col(timestamp_null("sent_at"))
        .col(timestamp_null("dead_at"))
        .col(timestamp_now("created_at"))
        .col(timestamp("expires_at"))
        .foreign_key(&mut tenant_fk("outbox", "outbox_tenant_id_fkey"))
        .check(check("outbox_attempts_check", Expr::col("attempts").gte(0)))
        .check(check(
            "outbox_channel_check",
            one_of("channel", &["email", "telegram", "backchannel"]),
        ))
        .check(check(
            "outbox_check",
            Condition::any()
                .add(
                    Condition::all()
                        .add(Expr::col("sent_at").is_null())
                        .add(Expr::col("dead_at").is_null()),
                )
                .add(Expr::col("body_enc").is_null()),
        ))
        .check(length_check("outbox_recipient_check", "recipient", 1, 320))
        .check(length_check("outbox_subject_check", "subject", 1, 998))
        .to_owned()
}

// `email` is the user's address when the token was issued: redeeming
// requires it to still be the user's address.
fn email_tokens() -> TableCreateStatement {
    Table::create()
        .table("email_tokens")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("user_id"))
        .col(hash("token_hash"))
        .col(string("purpose", 16))
        .col(text("email"))
        .col(text_null("new_email"))
        .col(timestamp("expires_at"))
        .col(timestamp_null("consumed_at"))
        .col(timestamp_now("created_at"))
        .index(&mut unique("email_tokens_token_hash_key", &["token_hash"]))
        .foreign_key(&mut tenant_ref(
            "email_tokens_tenant_id_user_id_fkey",
            "email_tokens",
            "user_id",
            "users",
        ))
        .check(check(
            "email_tokens_purpose_check",
            one_of("purpose", &["verify", "reset", "invite", "change"]),
        ))
        .check(check(
            "email_tokens_check",
            Condition::any()
                .add(
                    Condition::all()
                        .add(Expr::col("purpose").eq("change"))
                        .add(Expr::col("new_email").is_not_null()),
                )
                .add(
                    Condition::all()
                        .add(Expr::col("purpose").ne("change"))
                        .add(Expr::col("new_email").is_null()),
                ),
        ))
        .check(length_check("email_tokens_email_check", "email", 3, 254))
        .check(length_check(
            "email_tokens_new_email_check",
            "new_email",
            3,
            254,
        ))
        .to_owned()
}

fn known_devices() -> TableCreateStatement {
    Table::create()
        .table("known_devices")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("user_id"))
        .col(hash("device_hash"))
        .col(text_null("user_agent"))
        .col(timestamp_now("first_seen"))
        .col(timestamp_now("last_seen"))
        .col(timestamp("expires_at"))
        .index(&mut unique(
            "known_devices_tenant_id_user_id_device_hash_key",
            &["tenant_id", "user_id", "device_hash"],
        ))
        .foreign_key(&mut tenant_ref(
            "known_devices_tenant_id_user_id_fkey",
            "known_devices",
            "user_id",
            "users",
        ))
        .to_owned()
}

// No row = every channel on (notifications are opt-out).
fn notification_prefs() -> TableCreateStatement {
    Table::create()
        .table("notification_prefs")
        .col(uuid("tenant_id"))
        .col(uuid("user_id"))
        .col(string("event", 32))
        .col(boolean_default("email", true))
        .col(boolean_default("telegram", true))
        .col(timestamp_now("updated_at"))
        .primary_key(Index::create().col("tenant_id").col("user_id").col("event"))
        .foreign_key(&mut tenant_ref(
            "notification_prefs_tenant_id_user_id_fkey",
            "notification_prefs",
            "user_id",
            "users",
        ))
        .check(check(
            "notification_prefs_event_check",
            one_of(
                "event",
                &[
                    "password_changed",
                    "mfa_changed",
                    "email_changed",
                    "new_sign_in",
                    "token_reuse",
                    "identity_linked",
                ],
            ),
        ))
        .to_owned()
}
