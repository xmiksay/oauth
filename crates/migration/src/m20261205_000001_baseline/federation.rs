//! Upstream federation: per-tenant identity providers, the upstream
//! identities linked to users, the single-use state of upstream round trips
//! and the providers' group mappings.

use sea_orm_migration::prelude::*;

use crate::cols::*;

/// Identity providers come before groups (`group_members.idp_id`).
pub async fn providers(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    create(manager, vec![identity_providers()], vec![]).await
}

pub async fn up(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    create(
        manager,
        vec![user_identities(), federation_states(), idp_group_mappings()],
        vec![
            index(
                "federation_states_expires",
                "federation_states",
                &["expires_at"],
            ),
            // Lookups replacing earlier states, and the FK cascades from
            // transactions, users and providers.
            index(
                "federation_states_tx",
                "federation_states",
                &["tenant_id", "tx_id"],
            ),
            index(
                "federation_states_user",
                "federation_states",
                &["tenant_id", "user_id"],
            ),
            index(
                "federation_states_idp",
                "federation_states",
                &["tenant_id", "idp_id"],
            ),
            index(
                "idp_group_mappings_group",
                "idp_group_mappings",
                &["tenant_id", "group_id"],
            ),
        ],
    )
    .await
}

// URL and list rules (at most 50 `allowed_tenants`, only on an Entra
// provider; `email_domains` unique across a tenant's providers) are the
// API's (`api::idp_validate`, `api::idp_rules`). `generation` is bumped
// whenever issuer, client or discovery URL change: work verified against an
// older configuration must not land.
fn identity_providers() -> TableCreateStatement {
    Table::create()
        .table("identity_providers")
        .col(id())
        .col(uuid("tenant_id"))
        .col(string("name", 64))
        .col(string_default("kind", 16, "oidc"))
        .col(boolean_default("enabled", true))
        .col(boolean_default("visible", true))
        .col(text("issuer"))
        .col(text_null("discovery_url"))
        .col(text("client_id"))
        .col(blob_null("client_secret_sealed"))
        .col(string_default("client_auth", 8, "post"))
        .col(json("scopes"))
        .col(string_default("policy", 16, "link_only"))
        .col(boolean_default("trust_upstream_mfa", false))
        .col(text_null("mfa_acr"))
        .col(json("email_domains"))
        .col(
            ColumnDef::new("generation")
                .big_integer()
                .not_null()
                .default(1),
        )
        .col(timestamp_now("created_at"))
        .col(timestamp_now("updated_at"))
        .col(text_null("hosted_domain"))
        .col(json("allowed_tenants"))
        .col(boolean_default("trust_upstream_email", false))
        .col(boolean_default("managed", false))
        .index(&mut unique(
            "identity_providers_tenant_id_id_key",
            &["tenant_id", "id"],
        ))
        .index(&mut unique(
            "identity_providers_tenant_id_name_key",
            &["tenant_id", "name"],
        ))
        .foreign_key(&mut tenant_fk(
            "identity_providers",
            "identity_providers_tenant_id_fkey",
        ))
        .check(check(
            "identity_providers_client_auth_check",
            one_of("client_auth", &["post", "basic"]),
        ))
        .check(check(
            "identity_providers_generation_check",
            Expr::col("generation").gte(1),
        ))
        .check(check(
            "identity_providers_hosted_domain_google",
            Condition::any()
                .add(Expr::col("hosted_domain").is_null())
                .add(Expr::col("kind").eq("google")),
        ))
        .check(check(
            "identity_providers_kind_check",
            one_of("kind", &["oidc", "google", "entra", "github"]),
        ))
        .check(check(
            "identity_providers_policy_check",
            one_of("policy", &["jit", "link_only", "deny"]),
        ))
        .check(length_check("identity_providers_name_check", "name", 1, 64))
        .check(length_check(
            "identity_providers_issuer_check",
            "issuer",
            1,
            2048,
        ))
        .check(length_check(
            "identity_providers_discovery_url_check",
            "discovery_url",
            1,
            2048,
        ))
        .check(length_check(
            "identity_providers_client_id_check",
            "client_id",
            1,
            512,
        ))
        .check(length_check(
            "identity_providers_mfa_acr_check",
            "mfa_acr",
            1,
            256,
        ))
        .check(length_check(
            "identity_providers_hosted_domain_check",
            "hosted_domain",
            1,
            253,
        ))
        .to_owned()
}

// One identity per (IdP, subject), and a user links at most one identity
// per IdP.
fn user_identities() -> TableCreateStatement {
    Table::create()
        .table("user_identities")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("user_id"))
        .col(uuid("idp_id"))
        .col(string("subject", 255))
        .col(text_null("email"))
        .col(timestamp_now("linked_at"))
        .col(timestamp_null("last_used_at"))
        .index(&mut unique(
            "user_identities_tenant_id_idp_id_subject_key",
            &["tenant_id", "idp_id", "subject"],
        ))
        .index(&mut unique(
            "user_identities_tenant_id_user_id_idp_id_key",
            &["tenant_id", "user_id", "idp_id"],
        ))
        .foreign_key(&mut tenant_ref(
            "user_identities_tenant_id_user_id_fkey",
            "user_identities",
            "user_id",
            "users",
        ))
        .foreign_key(&mut tenant_ref(
            "user_identities_tenant_id_idp_id_fkey",
            "user_identities",
            "idp_id",
            "identity_providers",
        ))
        .check(length_check(
            "user_identities_subject_check",
            "subject",
            1,
            255,
        ))
        .check(length_check("user_identities_email_check", "email", 1, 320))
        .to_owned()
}

/// `(purpose = value) = (col IS NOT NULL)`, spelled out with AND / OR.
fn iff(purpose: &'static str, col: &'static str) -> Condition {
    Condition::any()
        .add(
            Condition::all()
                .add(Expr::col("purpose").eq(purpose))
                .add(Expr::col(col).is_not_null()),
        )
        .add(
            Condition::all()
                .add(Expr::col("purpose").ne(purpose))
                .add(Expr::col(col).is_null()),
        )
}

// A state belongs either to a login transaction (`login`) or to a signed-in
// user linking from My Account (`link`, `session_id` = the delegated session
// the link started from); `binding_hash` ties it to the starting browser.
fn federation_states() -> TableCreateStatement {
    Table::create()
        .table("federation_states")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid_null("tx_id"))
        .col(uuid("idp_id"))
        .col(hash("state_hash"))
        .col(hash("binding_hash"))
        .col(text("nonce"))
        .col(blob("pkce_verifier_sealed"))
        .col(big_integer("idp_generation"))
        .col(string("purpose", 8))
        .col(uuid_null("user_id"))
        .col(uuid_null("session_id"))
        .col(timestamp_now("created_at"))
        .col(timestamp("expires_at"))
        .index(&mut unique(
            "federation_states_state_hash_key",
            &["state_hash"],
        ))
        .foreign_key(&mut tenant_ref(
            "federation_states_tenant_id_tx_id_fkey",
            "federation_states",
            "tx_id",
            "login_transactions",
        ))
        .foreign_key(&mut tenant_ref(
            "federation_states_tenant_id_idp_id_fkey",
            "federation_states",
            "idp_id",
            "identity_providers",
        ))
        .foreign_key(&mut tenant_ref(
            "federation_states_tenant_id_user_id_fkey",
            "federation_states",
            "user_id",
            "users",
        ))
        .check(check(
            "federation_states_purpose_check",
            one_of("purpose", &["login", "link"]),
        ))
        .check(check("federation_states_check", iff("login", "tx_id")))
        .check(check("federation_states_check1", iff("link", "session_id")))
        .check(check("federation_states_check2", iff("link", "user_id")))
        .check(length_check(
            "federation_states_nonce_check",
            "nonce",
            1,
            128,
        ))
        .to_owned()
}

// An upstream claim value (`claim` = `value`) puts the signed-in user into
// a local group. Formats are the API's (`api::idp_group_mappings`).
fn idp_group_mappings() -> TableCreateStatement {
    Table::create()
        .table("idp_group_mappings")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("idp_id"))
        .col(string("claim", 64))
        .col(string("value", 256))
        .col(uuid("group_id"))
        .col(timestamp_now("created_at"))
        .index(&mut unique(
            "idp_group_mappings_tenant_id_id_key",
            &["tenant_id", "id"],
        ))
        .index(&mut unique(
            "idp_group_mappings_tenant_id_idp_id_claim_value_group_id_key",
            &["tenant_id", "idp_id", "claim", "value", "group_id"],
        ))
        .foreign_key(&mut tenant_ref(
            "idp_group_mappings_tenant_id_idp_id_fkey",
            "idp_group_mappings",
            "idp_id",
            "identity_providers",
        ))
        .foreign_key(&mut tenant_ref(
            "idp_group_mappings_tenant_id_group_id_fkey",
            "idp_group_mappings",
            "group_id",
            "groups",
        ))
        .check(length_check(
            "idp_group_mappings_claim_check",
            "claim",
            1,
            64,
        ))
        .check(length_check(
            "idp_group_mappings_value_check",
            "value",
            1,
            256,
        ))
        .to_owned()
}
