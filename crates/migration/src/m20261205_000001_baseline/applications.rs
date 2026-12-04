//! App registrations, their client secrets, exposed scopes and roles.

use sea_orm_migration::prelude::*;

use crate::cols::*;

pub async fn up(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    create(
        manager,
        vec![applications(), client_secrets(), app_scopes(), app_roles()],
        vec![
            index(
                "client_secrets_app",
                "client_secrets",
                &["tenant_id", "application_id"],
            ),
            // The expiry warning job's scan (`jobs::secret_expiry`).
            index(
                "client_secrets_expiry_pending_idx",
                "client_secrets",
                &["expires_at"],
            ),
        ],
    )
    .await
}

// Rules only the API can enforce (`api::validate`, `app_rules`; no portable
// form): URI formats, at most 32 `web_origins`, and an `api://X`
// `identifier_uri` naming the app's own client_id (needs concatenation).
fn applications() -> TableCreateStatement {
    Table::create()
        .table("applications")
        .col(id())
        .col(uuid("tenant_id"))
        .col(string("client_id", 128))
        .col(text("display_name"))
        .col(string("client_type", 16))
        .col(boolean_default("builtin", false))
        .col(json("redirect_uris"))
        .col(json("post_logout_redirect_uris"))
        .col(string_null("identifier_uri", 256))
        .col(string_default("access_token_format", 16, "jwt"))
        .col(string_default("signing_alg", 8, "RS256"))
        // Upper bound keeps key retirement (max access-token TTL + 1h) bounded.
        .col(integer_default("access_token_ttl_secs", 3600))
        .col(integer_default("refresh_token_ttl_secs", 1_209_600))
        .col(timestamp_now("created_at"))
        .col(timestamp_now("updated_at"))
        .col(json("web_origins"))
        .col(string_default("groups_claim_format", 8, "id"))
        .col(boolean_default("device_code_enabled", false))
        .col(string_default("mfa_policy", 16, "inherit"))
        .col(boolean_default("assignment_required", false))
        .col(text_null("backchannel_logout_uri"))
        .col(boolean_default(
            "backchannel_logout_session_required",
            false,
        ))
        .col(string_default("id_token_groups", 16, "none"))
        .col(boolean_default("managed", false))
        .col(string_default("id_token_roles", 16, "none"))
        .col(boolean_default("pkce_required", true))
        .col(boolean_default("allow_localhost_redirect", false))
        .index(&mut unique(
            "applications_tenant_id_id_key",
            &["tenant_id", "id"],
        ))
        .index(&mut unique(
            "applications_tenant_id_client_id_key",
            &["tenant_id", "client_id"],
        ))
        .index(&mut unique(
            "applications_tenant_id_identifier_uri_key",
            &["tenant_id", "identifier_uri"],
        ))
        .foreign_key(&mut tenant_fk(
            "applications",
            "applications_tenant_id_fkey",
        ))
        .check(check(
            "applications_access_token_format_check",
            one_of("access_token_format", &["jwt", "opaque"]),
        ))
        .check(check(
            "applications_access_token_ttl_secs_check",
            Expr::col("access_token_ttl_secs").between(300, 86_400),
        ))
        .check(check(
            "applications_allow_localhost_redirect_check",
            Condition::any()
                .add(Expr::col("allow_localhost_redirect").not())
                .add(Expr::col("client_type").eq("public")),
        ))
        .check(check(
            "applications_client_type_check",
            one_of("client_type", &["confidential", "public"]),
        ))
        .check(check(
            "applications_groups_claim_format_check",
            one_of("groups_claim_format", &["id", "name"]),
        ))
        .check(check(
            "applications_id_token_groups_check",
            one_of("id_token_groups", &["none", "all", "assigned"]),
        ))
        .check(check(
            "applications_id_token_roles_check",
            one_of("id_token_roles", &["none", "assigned"]),
        ))
        .check(check(
            "applications_mfa_policy_check",
            one_of("mfa_policy", &["inherit", "required"]),
        ))
        // Public clients always need PKCE.
        .check(check(
            "applications_pkce_required_check",
            Condition::any()
                .add(Expr::col("pkce_required"))
                .add(Expr::col("client_type").eq("confidential")),
        ))
        .check(check(
            "applications_refresh_token_ttl_secs_check",
            Expr::col("refresh_token_ttl_secs").gt(0),
        ))
        // Refresh-token families live at most 90 days.
        .check(check(
            "applications_refresh_ttl_max",
            Expr::col("refresh_token_ttl_secs").lte(7_776_000),
        ))
        .check(check(
            "applications_signing_alg_check",
            one_of("signing_alg", &["RS256", "ES256"]),
        ))
        .check(length_check(
            "applications_client_id_check",
            "client_id",
            1,
            128,
        ))
        .check(length_check(
            "applications_display_name_check",
            "display_name",
            1,
            256,
        ))
        .check(length_check(
            "applications_backchannel_logout_uri_check",
            "backchannel_logout_uri",
            1,
            2048,
        ))
        .to_owned()
}

fn client_secrets() -> TableCreateStatement {
    Table::create()
        .table("client_secrets")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("application_id"))
        .col(hash("secret_hash"))
        .col(text("hint"))
        .col(text_null("description"))
        .col(timestamp_null("expires_at"))
        .col(timestamp_now("created_at"))
        // When the expiry warning was queued, so it goes out once.
        .col(timestamp_null("expiry_notified_at"))
        // Registered by `oauth apply` from `client_secret_env` (#123).
        .col(boolean_default("managed", false))
        .foreign_key(&mut tenant_ref(
            "client_secrets_tenant_id_application_id_fkey",
            "client_secrets",
            "application_id",
            "applications",
        ))
        .to_owned()
}

// `value` is an RFC 6749 scope-token (`api::validate::permission_value`).
// References to a scope / role go through `(application_id, id)` so a row
// can't point at a scope of a different app than the resource it names.
fn app_scopes() -> TableCreateStatement {
    Table::create()
        .table("app_scopes")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("application_id"))
        .col(string("value", 120))
        .col(text("description"))
        .col(boolean_default("admin_consent_required", false))
        .col(timestamp_now("created_at"))
        .col(boolean_default("managed", false))
        .index(&mut unique(
            "app_scopes_application_id_value_key",
            &["application_id", "value"],
        ))
        .index(&mut unique(
            "app_scopes_application_id_id_key",
            &["application_id", "id"],
        ))
        .foreign_key(&mut tenant_ref(
            "app_scopes_tenant_id_application_id_fkey",
            "app_scopes",
            "application_id",
            "applications",
        ))
        .check(length_check("app_scopes_value_check", "value", 1, 120))
        .to_owned()
}

// `allowed_member_types`: a non-empty JSON array of `user` / `application`
// (`api::validate::member_types`).
fn app_roles() -> TableCreateStatement {
    Table::create()
        .table("app_roles")
        .col(id())
        .col(uuid("tenant_id"))
        .col(uuid("application_id"))
        .col(string("value", 120))
        .col(text("display_name"))
        .col(text("description"))
        .col(json("allowed_member_types"))
        .col(timestamp_now("created_at"))
        .col(boolean_default("managed", false))
        .index(&mut unique(
            "app_roles_application_id_value_key",
            &["application_id", "value"],
        ))
        .index(&mut unique(
            "app_roles_application_id_id_key",
            &["application_id", "id"],
        ))
        .foreign_key(&mut tenant_ref(
            "app_roles_tenant_id_application_id_fkey",
            "app_roles",
            "application_id",
            "applications",
        ))
        .check(length_check("app_roles_value_check", "value", 1, 120))
        .check(length_check(
            "app_roles_display_name_check",
            "display_name",
            1,
            256,
        ))
        .to_owned()
}
