//! Tenants on custom hosts: a `custom` tenant at the root of its host and a
//! `custom_realm` tenant under `/realms/{slug}` of the same host — issuer,
//! discovery, code flow, login cookies and CSRF origin there; anything else
//! on a custom host is 404.

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use entity::enums::TenantPlacement::{Custom, CustomRealm};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter};
use serde_json::{Value, json};

use crate::common::{
    self, PUBLIC_URL, at,
    browser::send,
    flow::{Fixture, PASSWORD, T},
    realm::{EMAIL, Realm, add_placed, add_realm, redeem_at, sign_in_at, start_at},
};

const HOST: &str = "login.acme.test";
const ROOT: &str = "https://login.acme.test";
const DISCOVERY: &str = "/.well-known/openid-configuration";

fn realm_base(slug: &str) -> String {
    format!("{ROOT}/realms/{slug}")
}

/// `acme` at the root of [`HOST`], `globex` under its `/realms/globex`.
async fn setup() -> (Fixture, Realm, Realm) {
    let f = Fixture::new().await;
    let acme = add_placed(&f, "acme", Custom, Some(HOST)).await;
    let globex = add_placed(&f, "globex", CustomRealm, Some(HOST)).await;
    (f, acme, globex)
}

fn claims(jwt: &str) -> Value {
    let payload = jwt.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

async fn get_json(f: &Fixture, uri: &str) -> (StatusCode, Value) {
    let (status, body) = common::get(&f.app, uri).await;
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn discovery_lives_on_the_custom_host() {
    let (f, _, _) = setup().await;
    for base in [ROOT.to_owned(), realm_base("globex")] {
        let (status, doc) = get_json(&f, &format!("{base}{DISCOVERY}")).await;
        assert_eq!(status, StatusCode::OK, "{base}: {doc}");
        assert_eq!(doc["issuer"], base);
        assert_eq!(doc["token_endpoint"], format!("{base}/oauth2/token"));
        assert_eq!(doc["jwks_uri"], format!("{base}/discovery/keys"));
    }
    // DNS names are case-insensitive; the default port is the same origin.
    for uri in [
        format!("https://LOGIN.Acme.TEST{DISCOVERY}"),
        format!("https://login.acme.test:443{DISCOVERY}"),
    ] {
        let (status, doc) = get_json(&f, &uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_eq!(doc["issuer"], ROOT);
    }
}

#[tokio::test]
async fn code_flow_with_the_custom_issuer() {
    let (f, acme, globex) = setup().await;
    for (tenant, base) in [(&acme, ROOT.to_owned()), (&globex, realm_base("globex"))] {
        let mut browser = f.browser();
        let code = sign_in_at(&mut browser, &base).await;
        let (status, tokens) = redeem_at(&f, tenant, &base, &code).await;
        assert_eq!(status, StatusCode::OK, "{base}: {tokens}");
        assert_eq!(claims(tokens["id_token"].as_str().unwrap())["iss"], base);
        let access = tokens["access_token"].as_str().unwrap();
        assert_eq!(claims(access)["iss"], base);
        let req = Request::get(format!("{base}/oauth2/userinfo"))
            .header(header::AUTHORIZATION, format!("Bearer {access}"))
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = send(&f.app, req).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // The custom host serves no other tenant's tokens.
        let other = if base == ROOT {
            realm_base("globex")
        } else {
            ROOT.to_owned()
        };
        let req = Request::get(format!("{other}/oauth2/userinfo"))
            .header(header::AUTHORIZATION, format!("Bearer {access}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(&f.app, req).await.0, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn login_cookies_and_csrf_on_the_custom_host() {
    let (f, _, _) = setup().await;
    // The root tenant keeps the host tenants' cookie names, the realm
    // tenant carries its slug.
    for (base, sid) in [
        (ROOT.to_owned(), "__Host-oauth_sid"),
        (realm_base("globex"), "__Host-oauth_sid_globex"),
    ] {
        let mut browser = f.browser();
        let tx = start_at(&mut browser, &base).await;
        let password = format!("{base}/api/authn/tx/{tx}/password");
        let creds = json!({ "email": EMAIL, "password": PASSWORD });
        // Only the custom host's origin passes the CSRF check.
        for wrong in [PUBLIC_URL, &at(T, ""), "https://login.acme.test:8443"] {
            let (status, _, body) = browser.post_json(&password, &creds, wrong).await;
            assert_eq!(
                (status, body["error"].as_str()),
                (StatusCode::FORBIDDEN, Some("csrf_rejected")),
                "{base} {wrong}"
            );
        }
        let (status, headers, body) = browser.post_json(&password, &creds, ROOT).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let cookie = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|c| c.starts_with(&format!("{sid}=")))
            .unwrap_or_else(|| panic!("{base}: {headers:?}"));
        assert!(cookie.contains("; Path=/;"), "{cookie}");
        assert!(!cookie.to_ascii_lowercase().contains("domain"), "{cookie}");
    }
}

#[tokio::test]
async fn unknown_and_misplaced_custom_addresses_are_404() {
    let (f, acme, _) = setup().await;
    add_realm(&f, "initech").await;
    let initech_on_custom = realm_base("initech");
    for uri in [
        // Hosts no tenant has.
        format!("https://unknown.test{DISCOVERY}"),
        format!("https://unknown.test/realms/globex{DISCOVERY}"),
        // Another port, a trailing dot.
        format!("https://login.acme.test:8443{DISCOVERY}"),
        format!("https://login.acme.test.{DISCOVERY}"),
        // Realms on the custom host: only its own `custom_realm` tenants.
        realm_base("unknown"),
        format!("{}{DISCOVERY}", realm_base("acme")),
        format!("{initech_on_custom}{DISCOVERY}"),
        // Custom tenants live on their host only.
        format!("{PUBLIC_URL}/realms/globex{DISCOVERY}"),
        at("acme", DISCOVERY),
        at("globex", DISCOVERY),
        // The Telegram webhook is apex-only.
        format!("{ROOT}/telegram/webhook"),
    ] {
        assert_eq!(
            common::get(&f.app, &uri).await.0,
            StatusCode::NOT_FOUND,
            "{uri}"
        );
    }
    // A host with only realm tenants has no root.
    add_placed(&f, "umbrella", CustomRealm, Some("realms.only.test")).await;
    let realms_only = "https://realms.only.test";
    assert_eq!(
        common::get(&f.app, &format!("{realms_only}/realms/umbrella{DISCOVERY}"))
            .await
            .0,
        StatusCode::OK
    );
    for path in ["/", DISCOVERY] {
        let uri = format!("{realms_only}{path}");
        let status = common::get(&f.app, &uri).await.0;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
    // A disabled custom tenant is gone too.
    let mut row: entity::tenants::ActiveModel = acme.tenant.into();
    row.disabled = Set(true);
    row.update(&f.db).await.unwrap();
    let status = common::get(&f.app, &format!("{ROOT}{DISCOVERY}")).await.0;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn built_in_redirects_follow_the_custom_host() {
    let (f, acme, globex) = setup().await;
    for (tenant, base) in [(&acme, ROOT.to_owned()), (&globex, realm_base("globex"))] {
        let portal = entity::applications::Entity::find()
            .filter(entity::applications::Column::TenantId.eq(tenant.tenant.id))
            .filter(entity::applications::Column::ClientId.eq("admin-portal"))
            .one(&f.db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            portal.redirect_uris.to_vec(),
            [format!("{base}/admin/callback")]
        );
    }
}
