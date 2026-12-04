//! Passkeys (WebAuthn) and the Telegram second factor.

use sea_orm_migration::prelude::*;

use super::cols::*;

pub async fn up(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    create(
        manager,
        vec![
            webauthn_credentials(),
            webauthn_challenges(),
            telegram_links(),
            telegram_link_codes(),
            telegram_otps(),
        ],
        vec![
            index(
                "webauthn_credentials_user",
                "webauthn_credentials",
                &["tenant_id", "user_id"],
            ),
            index(
                "webauthn_challenges_user",
                "webauthn_challenges",
                &["tenant_id", "user_id", "purpose"],
            ),
            index("webauthn_challenges_tx", "webauthn_challenges", &["tx_id"]),
            index(
                "webauthn_challenges_expires",
                "webauthn_challenges",
                &["expires_at"],
            ),
            index("telegram_links_chat", "telegram_links", &["chat_id"]),
            index(
                "telegram_link_codes_user",
                "telegram_link_codes",
                &["tenant_id", "user_id"],
            ),
            index(
                "telegram_link_codes_expires",
                "telegram_link_codes",
                &["expires_at"],
            ),
            index(
                "telegram_otps_user",
                "telegram_otps",
                &["tenant_id", "user_id"],
            ),
            index("telegram_otps_expires", "telegram_otps", &["expires_at"]),
        ],
    )
    .await
}

// `public_key` is the COSE_Key exactly as the authenticator sent it; `alg`
// repeats its algorithm so the DB can refuse anything the verifier can't
// use. Byte sizes and the transport list are bounded by the registration
// code (`passkey`).
fn webauthn_credentials() -> TableCreateStatement {
    Table::create()
        .table("webauthn_credentials")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("user_id"))
        .col(ColumnDef::new("credential_id").var_binary(1023).not_null())
        .col(blob("public_key"))
        .col(integer("alg"))
        .col(
            ColumnDef::new("sign_count")
                .big_integer()
                .not_null()
                .default(0),
        )
        .col(text("rp_id"))
        .col(json("transports"))
        .col(uuid("aaguid"))
        .col(text("name"))
        .col(boolean("backup_eligible"))
        .col(boolean("backup_state"))
        .col(timestamp_now("created_at"))
        .col(timestamp_null("last_used_at"))
        .index(&mut unique(
            "webauthn_credentials_tenant_id_credential_id_key",
            &["tenant_id", "credential_id"],
        ))
        .foreign_key(&mut tenant_ref(
            "webauthn_credentials_tenant_id_user_id_fkey",
            "webauthn_credentials",
            "user_id",
            "users",
        ))
        .check(check(
            "webauthn_credentials_alg_check",
            Expr::col("alg").is_in([-7, -8, -257]),
        ))
        .check(check(
            "webauthn_credentials_sign_count_check",
            Expr::col("sign_count").between(0, 4_294_967_295_i64),
        ))
        // A synced passkey is backup-eligible by definition (WebAuthn §6.1).
        .check(check(
            "webauthn_credentials_check",
            Condition::any()
                .add(Expr::col("backup_eligible"))
                .add(Expr::col("backup_state").not()),
        ))
        .check(length_check(
            "webauthn_credentials_rp_id_check",
            "rp_id",
            1,
            253,
        ))
        .check(length_check(
            "webauthn_credentials_name_check",
            "name",
            1,
            64,
        ))
        .to_owned()
}

// Login challenges belong to a login transaction (the user is known only
// at the MFA step); the others always to a user and never to a transaction.
fn webauthn_challenges() -> TableCreateStatement {
    Table::create()
        .table("webauthn_challenges")
        .col(id())
        .col(uuid("tenant_id"))
        .col(hash("challenge_hash"))
        .col(string("purpose", 16))
        .col(uuid_null("user_id"))
        .col(uuid_null("tx_id"))
        .col(timestamp_now("created_at"))
        .col(timestamp("expires_at"))
        .index(&mut unique(
            "webauthn_challenges_challenge_hash_key",
            &["challenge_hash"],
        ))
        .foreign_key(&mut tenant_fk(
            "webauthn_challenges",
            "webauthn_challenges_tenant_id_fkey",
        ))
        .foreign_key(&mut tenant_ref(
            "webauthn_challenges_tenant_id_user_id_fkey",
            "webauthn_challenges",
            "user_id",
            "users",
        ))
        .foreign_key(&mut tenant_ref(
            "webauthn_challenges_tenant_id_tx_id_fkey",
            "webauthn_challenges",
            "tx_id",
            "login_transactions",
        ))
        .check(check(
            "webauthn_challenges_purpose_check",
            one_of("purpose", &["register", "login", "reauth"]),
        ))
        .check(check(
            "webauthn_challenges_check",
            Condition::any()
                .add(
                    Condition::all()
                        .add(Expr::col("purpose").eq("login"))
                        .add(Expr::col("tx_id").is_not_null()),
                )
                .add(
                    Condition::all()
                        .add(Expr::col("purpose").ne("login"))
                        .add(Expr::col("user_id").is_not_null())
                        .add(Expr::col("tx_id").is_null()),
                ),
        ))
        .to_owned()
}

fn telegram_links() -> TableCreateStatement {
    Table::create()
        .table("telegram_links")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("user_id"))
        .col(big_integer("chat_id"))
        .col(text_null("username"))
        .col(timestamp_now("linked_at"))
        .index(&mut unique(
            "telegram_links_tenant_id_user_id_key",
            &["tenant_id", "user_id"],
        ))
        .foreign_key(&mut tenant_ref(
            "telegram_links_tenant_id_user_id_fkey",
            "telegram_links",
            "user_id",
            "users",
        ))
        .check(length_check(
            "telegram_links_username_check",
            "username",
            1,
            64,
        ))
        .to_owned()
}

fn telegram_link_codes() -> TableCreateStatement {
    Table::create()
        .table("telegram_link_codes")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("user_id"))
        .col(hash("code_hash"))
        .col(timestamp_now("created_at"))
        .col(timestamp("expires_at"))
        .index(&mut unique(
            "telegram_link_codes_code_hash_key",
            &["code_hash"],
        ))
        .foreign_key(&mut tenant_ref(
            "telegram_link_codes_tenant_id_user_id_fkey",
            "telegram_link_codes",
            "user_id",
            "users",
        ))
        .to_owned()
}

fn telegram_otps() -> TableCreateStatement {
    Table::create()
        .table("telegram_otps")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("tx_id"))
        .col(uuid("user_id"))
        .col(hash("code_hash"))
        // Guesses at the current code; at 5 it is dead.
        .col(integer_default("attempts", 0))
        .col(timestamp_now("sent_at"))
        .col(timestamp("expires_at"))
        .index(&mut unique(
            "telegram_otps_tenant_id_tx_id_key",
            &["tenant_id", "tx_id"],
        ))
        .foreign_key(&mut tenant_ref(
            "telegram_otps_tenant_id_tx_id_fkey",
            "telegram_otps",
            "tx_id",
            "login_transactions",
        ))
        .foreign_key(&mut tenant_ref(
            "telegram_otps_tenant_id_user_id_fkey",
            "telegram_otps",
            "user_id",
            "users",
        ))
        .check(check(
            "telegram_otps_attempts_check",
            Expr::col("attempts").between(0, 5),
        ))
        .to_owned()
}
