//! OIDC runtime state: browser sessions (+ the clients that got tokens in
//! them), login transactions, authorization codes, refresh tokens, opaque
//! access tokens and rate-limit buckets. Every bearer value (cookie, code,
//! token) is stored only as its SHA-256 hash.
//!
//! `session_id`, `authorization_code_id` and `family_id` are deliberately
//! plain columns, not FKs: sessions and codes are swept on expiry while the
//! tokens they produced live on, and the ids only serve as claims /
//! revocation keys.

use sea_orm_migration::prelude::*;

use super::cols::*;

pub async fn up(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    create(
        manager,
        vec![
            sessions(),
            session_clients(),
            login_transactions(),
            authorization_codes(),
            refresh_tokens(),
            opaque_access_tokens(),
            rate_limit_buckets(),
        ],
        vec![
            index("sessions_user", "sessions", &["tenant_id", "user_id"]),
            index("sessions_expires", "sessions", &["expires_at"]),
            index(
                "session_clients_application",
                "session_clients",
                &["tenant_id", "application_id"],
            ),
            index(
                "login_transactions_expires",
                "login_transactions",
                &["expires_at"],
            ),
            index(
                "authorization_codes_expires",
                "authorization_codes",
                &["expires_at"],
            ),
            index("refresh_tokens_family", "refresh_tokens", &["family_id"]),
            index(
                "refresh_tokens_code",
                "refresh_tokens",
                &["authorization_code_id"],
            ),
            index("refresh_tokens_expires", "refresh_tokens", &["expires_at"]),
            // Revocations per signed-out session and per withdrawn
            // (client, resource) consent.
            index(
                "refresh_tokens_session",
                "refresh_tokens",
                &["tenant_id", "session_id"],
            ),
            index(
                "refresh_tokens_grant",
                "refresh_tokens",
                &["tenant_id", "application_id", "resource_application_id"],
            ),
            index(
                "opaque_access_tokens_code",
                "opaque_access_tokens",
                &["authorization_code_id"],
            ),
            index(
                "opaque_access_tokens_family",
                "opaque_access_tokens",
                &["family_id"],
            ),
            index(
                "opaque_access_tokens_expires",
                "opaque_access_tokens",
                &["expires_at"],
            ),
            index(
                "opaque_access_tokens_grant",
                "opaque_access_tokens",
                &["tenant_id", "application_id", "resource_application_id"],
            ),
            index(
                "rate_limit_buckets_expires",
                "rate_limit_buckets",
                &["expires_at"],
            ),
        ],
    )
    .await
}

fn sessions() -> TableCreateStatement {
    Table::create()
        .table("sessions")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("user_id"))
        .col(hash("token_hash"))
        .col(json("amr"))
        .col(timestamp("auth_time"))
        .col(text_null("ip"))
        .col(text_null("user_agent"))
        .col(timestamp_now("created_at"))
        .col(timestamp("expires_at"))
        .index(&mut unique("sessions_token_hash_key", &["token_hash"]))
        .index(&mut unique(
            "sessions_tenant_id_id_key",
            &["tenant_id", "id"],
        ))
        .foreign_key(&mut tenant_ref(
            "sessions_tenant_id_user_id_fkey",
            "sessions",
            "user_id",
            "users",
        ))
        .to_owned()
}

// Which clients obtained tokens in which session: the recipients of a
// back-channel logout. Rows go with their session and their application.
fn session_clients() -> TableCreateStatement {
    Table::create()
        .table("session_clients")
        .col(uuid("tenant_id"))
        .col(uuid("session_id"))
        .col(uuid("application_id"))
        .col(timestamp_now("created_at"))
        .primary_key(Index::create().col("session_id").col("application_id"))
        .foreign_key(&mut tenant_ref(
            "session_clients_tenant_id_session_id_fkey",
            "session_clients",
            "session_id",
            "sessions",
        ))
        .foreign_key(&mut tenant_ref(
            "session_clients_tenant_id_application_id_fkey",
            "session_clients",
            "application_id",
            "applications",
        ))
        .to_owned()
}

// `amr` / `auth_time` are set once the user authenticated in this
// transaction (else an existing session is reused and `session_id` names
// it). `binding_hash` is the SHA-256 of the browser-binding cookie set by
// /authorize. `federated` = {idp_id, generation} of an upstream sign-in
// waiting at a later stage; `step_up` continues `session_id`'s sign-in with
// a second factor.
fn login_transactions() -> TableCreateStatement {
    Table::create()
        .table("login_transactions")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("application_id"))
        .col(json("params"))
        .col(string("stage", 16))
        .col(uuid_null("user_id"))
        .col(json("amr"))
        .col(timestamp_null("auth_time"))
        .col(uuid_null("session_id"))
        .col(hash("binding_hash"))
        .col(timestamp_now("created_at"))
        .col(timestamp("expires_at"))
        .col(json_null("pending_identity"))
        .col(json_null("federated"))
        .col(boolean_default("step_up", false))
        .index(&mut unique(
            "login_transactions_tenant_id_id",
            &["tenant_id", "id"],
        ))
        .foreign_key(&mut tenant_ref(
            "login_transactions_tenant_id_application_id_fkey",
            "login_transactions",
            "application_id",
            "applications",
        ))
        .foreign_key(&mut tenant_ref(
            "login_transactions_tenant_id_user_id_fkey",
            "login_transactions",
            "user_id",
            "users",
        ))
        .check(check(
            "login_transactions_stage_check",
            one_of(
                "stage",
                &[
                    "password",
                    "mfa",
                    "change_password",
                    "consent",
                    "link",
                    "mfa_enroll",
                ],
            ),
        ))
        .to_owned()
}

/// The client and resource FKs of the token tables.
fn app_refs(
    table: &'static str,
    client: &'static str,
    resource: &'static str,
    user: &'static str,
) -> [ForeignKeyCreateStatement; 3] {
    [
        tenant_ref(client, table, "application_id", "applications"),
        tenant_ref(resource, table, "resource_application_id", "applications"),
        tenant_ref(user, table, "user_id", "users"),
    ]
}

fn with_fks(table: &mut TableCreateStatement, fks: [ForeignKeyCreateStatement; 3]) {
    for mut fk in fks {
        table.foreign_key(&mut fk);
    }
}

fn authorization_codes() -> TableCreateStatement {
    let mut table = Table::create()
        .table("authorization_codes")
        .col(id())
        .col(uuid("tenant_id"))
        .col(hash("code_hash"))
        .col(uuid("application_id"))
        .col(uuid("user_id"))
        .col(uuid("session_id"))
        .col(text("redirect_uri"))
        .col(json("scopes"))
        .col(uuid_null("resource_application_id"))
        .col(text_null("nonce"))
        .col(text("code_challenge"))
        .col(json("amr"))
        .col(timestamp("auth_time"))
        .col(timestamp_now("created_at"))
        .col(timestamp("expires_at"))
        .col(timestamp_null("consumed_at"))
        .index(&mut unique(
            "authorization_codes_code_hash_key",
            &["code_hash"],
        ))
        .to_owned();
    with_fks(
        &mut table,
        app_refs(
            "authorization_codes",
            "authorization_codes_tenant_id_application_id_fkey",
            "authorization_codes_tenant_id_resource_application_id_fkey",
            "authorization_codes_tenant_id_user_id_fkey",
        ),
    );
    table
}

fn refresh_tokens() -> TableCreateStatement {
    let mut table = Table::create()
        .table("refresh_tokens")
        .col(id())
        .col(uuid("tenant_id"))
        .col(hash("token_hash"))
        .col(uuid("family_id"))
        .col(uuid("application_id"))
        .col(uuid("user_id"))
        .col(uuid("session_id"))
        .col(uuid_null("authorization_code_id"))
        .col(json("scopes"))
        .col(uuid_null("resource_application_id"))
        .col(json("amr"))
        .col(timestamp("auth_time"))
        .col(timestamp_now("created_at"))
        .col(timestamp("expires_at"))
        .col(timestamp_null("rotated_at"))
        .col(timestamp_null("revoked_at"))
        .index(&mut unique(
            "refresh_tokens_token_hash_key",
            &["token_hash"],
        ))
        .to_owned();
    with_fks(
        &mut table,
        app_refs(
            "refresh_tokens",
            "refresh_tokens_tenant_id_application_id_fkey",
            "refresh_tokens_tenant_id_resource_application_id_fkey",
            "refresh_tokens_tenant_id_user_id_fkey",
        ),
    );
    table
}

fn opaque_access_tokens() -> TableCreateStatement {
    let mut table = Table::create()
        .table("opaque_access_tokens")
        .col(id())
        .col(uuid("tenant_id"))
        .col(hash("token_hash"))
        .col(uuid("application_id"))
        .col(uuid_null("resource_application_id"))
        .col(uuid_null("user_id"))
        .col(uuid_null("authorization_code_id"))
        .col(uuid_null("family_id"))
        .col(json("claims"))
        .col(timestamp_now("created_at"))
        .col(timestamp("expires_at"))
        .col(timestamp_null("revoked_at"))
        .index(&mut unique(
            "opaque_access_tokens_token_hash_key",
            &["token_hash"],
        ))
        .to_owned();
    with_fks(
        &mut table,
        app_refs(
            "opaque_access_tokens",
            "opaque_access_tokens_tenant_id_application_id_fkey",
            "opaque_access_tokens_tenant_id_resource_application_id_fkey",
            "opaque_access_tokens_tenant_id_user_id_fkey",
        ),
    );
    table
}

// Fixed-window counters; `key_hash` = SHA-256 of the bucket key (which may
// contain an email address, so it is not stored in clear).
fn rate_limit_buckets() -> TableCreateStatement {
    Table::create()
        .table("rate_limit_buckets")
        .col(uuid("tenant_id"))
        .col(hash("key_hash"))
        .col(timestamp("window_start"))
        .col(integer("count"))
        .col(timestamp("expires_at"))
        .primary_key(
            Index::create()
                .col("tenant_id")
                .col("key_hash")
                .col("window_start"),
        )
        .foreign_key(&mut tenant_fk(
            "rate_limit_buckets",
            "rate_limit_buckets_tenant_id_fkey",
        ))
        .to_owned()
}
