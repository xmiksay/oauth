//! CORS for cross-origin SPAs on the protocol endpoints an SPA needs
//! (discovery, JWKS, token, revoke, userinfo) — never on the login or
//! management APIs. Contract: `docs/cors.md`.
//!
//! An app's effective allowed origins are its explicit `web_origins` plus,
//! for a public client, the origins of its redirect URIs ([`effective_origins`],
//! the one derivation, in `entity::origins`). They are indexed in
//! `application_origins` (rewritten by every app write, [`origins`]) so a
//! request's origin is looked up, then checked against the matched apps
//! themselves. Origins are compared as exact strings in the browser's
//! serialization (`scheme://host[:port]`, lowercase, default
//! port omitted), which [`validate_origin`] enforces on input.

mod http;
pub mod origins;

use anyhow::Context;
use entity::{application_origins, applications};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

use entity::origins::check_origin;
pub use entity::origins::{effective_origins, origin_of};
pub use http::{for_client, preflight_get, preflight_get_post, preflight_post, tenant_wide};

/// A web origin as a browser serializes it in `Origin`: `https://host[:port]`
/// or `http://127.0.0.1[:port]` / `http://[::1][:port]` (the loopback rule
/// of redirect URIs). Lowercase, no default port, no path, query, fragment,
/// userinfo or wildcard; https hosts are DNS names or IPv4 literals
/// (internationalized names in punycode).
pub fn validate_origin(origin: &str) -> Result<(), String> {
    check_origin(origin, false)
}

pub fn allows(app: &applications::Model, origin: &str) -> bool {
    effective_origins(app).iter().any(|o| o == origin)
}

/// True if any app of the tenant allows `origin`.
pub async fn tenant_allows(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    origin: &str,
) -> anyhow::Result<bool> {
    // Shape check only: whether `localhost` is allowed is per app (`allows`).
    if check_origin(origin, true).is_err() {
        return Ok(false);
    }
    let ids: Vec<Uuid> = application_origins::Entity::find()
        .select_only()
        .column(application_origins::Column::ApplicationId)
        .filter(application_origins::Column::TenantId.eq(tenant_id))
        .filter(application_origins::Column::Origin.eq(origin))
        .into_tuple()
        .all(conn)
        .await
        .context("looking up the origin")?;
    if ids.is_empty() {
        return Ok(false);
    }
    // The index only narrows the apps down; `allows` stays the rule.
    let apps = applications::Entity::find()
        .filter(applications::Column::TenantId.eq(tenant_id))
        .filter(applications::Column::Id.is_in(ids))
        .all(conn)
        .await
        .context("loading the apps allowing the origin")?;
    Ok(apps.iter().any(|app| allows(app, origin)))
}

#[cfg(test)]
mod tests {
    use entity::enums::{AccessTokenFormat, ClientType, GroupsClaimFormat, SigningAlg};

    use super::*;

    #[test]
    fn origins_must_be_serialized_exactly() {
        for ok in [
            "https://app.example",
            "https://app.example:8443",
            "https://xn--bcher-kva.example",
            "https://192.0.2.1",
            "http://127.0.0.1",
            "http://127.0.0.1:5173",
            "http://[::1]:8080",
        ] {
            assert!(validate_origin(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "null",
            "app.example",
            "https://",
            "https://app.example/",
            "https://app.example/cb",
            "https://app.example?x",
            "https://app.example#x",
            "https://*.app.example",
            "https://App.example",
            "HTTPS://app.example",
            "https://app.example:443",
            "http://127.0.0.1:80",
            "https://app.example:0",
            "https://app.example:08443",
            "https://app.example:99999",
            "https://app.example:",
            "https://user@app.example",
            "http://app.example",
            "http://localhost:5173",
            "http://127.0.0.1.evil.example",
            "https://-app.example",
            "https://app..example",
            "https://bücher.example",
            "https://[::1]",
            "wss://app.example",
            "https://app.example ",
        ] {
            assert!(validate_origin(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn redirect_uri_origins() {
        let cases = [
            ("https://app.example/cb", Some("https://app.example")),
            (
                "https://App.Example:443/cb?x=1",
                Some("https://app.example"),
            ),
            ("https://app.example:8443", Some("https://app.example:8443")),
            ("http://127.0.0.1/cb", Some("http://127.0.0.1")),
            ("http://[::1]:53124/cb", Some("http://[::1]:53124")),
            ("com.example.app:/cb", None),
            ("https://[2001:db8::1]/cb", None),
        ];
        for (uri, want) in cases {
            assert_eq!(origin_of(uri, false).as_deref(), want, "{uri}");
        }
        let local = "http://localhost:8250/cb";
        assert_eq!(origin_of(local, false), None);
        assert_eq!(
            origin_of(local, true).as_deref(),
            Some("http://localhost:8250")
        );
        assert_eq!(
            origin_of("http://localhost/cb", true).as_deref(),
            Some("http://localhost")
        );
        // Explicit web origins keep the IP-only rule.
        assert!(validate_origin("http://localhost:8250").is_err());
    }

    #[test]
    fn localhost_redirect_origins_only_for_opted_in_apps() {
        let mut public = app(ClientType::Public, &[]);
        public.redirect_uris = vec!["http://localhost:8250/cb".into()].into();
        assert!(effective_origins(&public).is_empty());
        public.allow_localhost_redirect = true;
        assert_eq!(effective_origins(&public), ["http://localhost:8250"]);
        assert!(allows(&public, "http://localhost:8250"));
        assert!(!allows(&public, "http://localhost:9000"));
    }

    fn app(client_type: ClientType, explicit: &[&str]) -> applications::Model {
        let now = chrono::Utc::now().fixed_offset();
        applications::Model {
            id: Uuid::nil(),
            tenant_id: Uuid::nil(),
            client_id: "x".into(),
            display_name: "x".into(),
            client_type,
            builtin: false,
            redirect_uris: vec![
                "https://spa.example/cb".into(),
                "https://spa.example/b".into(),
            ]
            .into(),
            post_logout_redirect_uris: vec!["https://bye.example/".into()].into(),
            web_origins: explicit.iter().map(|s| (*s).to_owned()).collect(),
            identifier_uri: None,
            access_token_format: AccessTokenFormat::Jwt,
            signing_alg: SigningAlg::Rs256,
            groups_claim_format: GroupsClaimFormat::Id,
            id_token_groups: entity::enums::IdTokenGroups::None,
            id_token_roles: entity::enums::IdTokenRoles::None,
            assignment_required: false,
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 3600,
            device_code_enabled: false,
            pkce_required: true,
            allow_localhost_redirect: false,
            mfa_policy: entity::enums::AppMfaPolicy::Inherit,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: false,
            managed: false,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn effective_is_explicit_union_public_redirect_origins() {
        let public = app(ClientType::Public, &["https://other.example"]);
        assert_eq!(
            effective_origins(&public),
            ["https://other.example", "https://spa.example"]
        );
        assert!(allows(&public, "https://spa.example"));
        assert!(
            !allows(&public, "https://bye.example"),
            "post-logout URIs don't count"
        );
        let confidential = app(ClientType::Confidential, &["https://other.example"]);
        assert_eq!(effective_origins(&confidential), ["https://other.example"]);
        assert!(!allows(&confidential, "https://spa.example"));
    }
}
