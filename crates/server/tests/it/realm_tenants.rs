//! Realm tenants on the apex (`apex_realm`, `{PUBLIC_URL}/realms/{slug}`):
//! issuer, discovery and every endpoint under the realm's base URL, the
//! login API and its cookies there, 404 for anything else under `/realms/`.

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use oauth_server::app::{self, AppState};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter};
use serde_json::{Value, json};

use crate::common::{
    self, PUBLIC_URL, at,
    browser::send,
    flow::{Fixture, T},
    mgmt::{call, mint_user_token},
    realm::{EMAIL, add_realm, realm, redeem, sign_in, start},
};

const DISCOVERY: &str = "/.well-known/openid-configuration";

async fn get_json(f: &Fixture, uri: &str) -> (StatusCode, Value) {
    let (status, body) = common::get(&f.app, uri).await;
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

fn claims(jwt: &str) -> Value {
    let payload = jwt.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

#[tokio::test]
async fn discovery_and_jwks_live_under_the_realm() {
    let f = Fixture::new().await;
    add_realm(&f, "acme").await;
    let base = realm("acme", "");
    let (status, doc) = get_json(&f, &realm("acme", DISCOVERY)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(doc["issuer"], base);
    for (key, path) in [
        ("authorization_endpoint", "/oauth2/authorize"),
        ("token_endpoint", "/oauth2/token"),
        ("userinfo_endpoint", "/oauth2/userinfo"),
        ("jwks_uri", "/discovery/keys"),
        ("end_session_endpoint", "/oauth2/logout"),
    ] {
        assert_eq!(doc[key], realm("acme", path), "{key}");
    }
    let (status, jwks) = get_json(&f, &realm("acme", "/discovery/keys")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!jwks["keys"].as_array().unwrap().is_empty());
    // Its own keys, not the subdomain tenant's.
    let (_, other) = get_json(&f, &at(T, "/discovery/keys")).await;
    assert_ne!(jwks, other);
    // The management API is there too.
    let (status, _) = get_json(&f, &realm("acme", "/api/v1/users")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn code_flow_round_trip_with_the_realm_issuer() {
    let f = Fixture::new().await;
    let acme = add_realm(&f, "acme").await;
    let mut browser = f.browser();
    let code = sign_in(&mut browser, "acme").await;
    let (status, tokens) = redeem(&f, &acme, &code).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let id = claims(tokens["id_token"].as_str().unwrap());
    assert_eq!(id["iss"], realm("acme", ""));
    let access = tokens["access_token"].as_str().unwrap();
    assert_eq!(claims(access)["iss"], realm("acme", ""));

    let req = Request::get(realm("acme", "/oauth2/userinfo"))
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = send(&f.app, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let info: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(info["sub"], id["sub"]);
    // The realm's token is no good at the subdomain tenant's userinfo.
    let req = Request::get(at(T, "/oauth2/userinfo"))
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&f.app, req).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_api_cookies_and_csrf_under_the_realm() {
    let f = Fixture::new().await;
    add_realm(&f, "acme").await;
    let mut browser = f.browser();
    let tx = start(&mut browser, "acme").await;
    assert!(browser.cookies.contains_key("__Host-oauth_tx_acme"));
    assert!(!browser.cookies.contains_key("__Host-oauth_tx"));
    let (status, _, _) = browser
        .get(&realm("acme", &format!("/api/authn/tx/{tx}")))
        .await;
    assert_eq!(status, StatusCode::OK);
    // The CSRF origin is the apex origin, which the realm shares.
    let password = realm("acme", &format!("/api/authn/tx/{tx}/password"));
    let creds = json!({ "email": EMAIL, "password": common::flow::PASSWORD });
    let (status, _, body) = browser.post_json(&password, &creds, &at(T, "")).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("csrf_rejected"))
    );
    let (status, headers, _) = browser.post_json(&password, &creds, PUBLIC_URL).await;
    assert_eq!(status, StatusCode::OK);
    let sid = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|c| c.starts_with("__Host-oauth_sid_acme="))
        .unwrap_or_else(|| panic!("{headers:?}"));
    assert!(
        sid.contains("; Path=/;") && sid.contains("; Secure"),
        "{sid}"
    );
    assert!(!sid.to_ascii_lowercase().contains("domain"), "{sid}");
    assert!(browser.cookies.contains_key("__Host-oauth_dev_acme"));

    // Signing out clears the realm's session cookie only.
    let logout = realm("acme", "/oauth2/logout");
    let (status, _, body) = browser.post_json(&logout, &json!({}), PUBLIC_URL).await;
    assert_eq!(
        (status, &body["signed_out"]),
        (StatusCode::OK, &json!(true))
    );
    assert!(!browser.cookies.contains_key("__Host-oauth_sid_acme"));
}

#[tokio::test]
async fn the_management_api_and_spa_uris_follow_the_realm() {
    let f = Fixture::new().await;
    let acme = add_realm(&f, "acme").await;
    let user = oauth_server::directory::find_user_by_email(&f.db, acme.tenant.id, EMAIL)
        .await
        .unwrap()
        .unwrap();
    let token = mint_user_token(&f.db, &f.config, &acme.tenant, &user).await;
    let (status, me) = call(
        &f.app,
        Method::GET,
        &realm("acme", "/api/v1/me"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{me}");
    // Not on the subdomain tenant's host.
    let (status, _) = call(
        &f.app,
        Method::GET,
        &at(T, "/api/v1/me"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // The built-in SPAs redirect under the realm.
    let portal = entity::applications::Entity::find()
        .filter(entity::applications::Column::TenantId.eq(acme.tenant.id))
        .filter(entity::applications::Column::ClientId.eq("admin-portal"))
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        portal.redirect_uris.to_vec(),
        [realm("acme", "/admin/callback")]
    );
}

#[tokio::test]
async fn unknown_disabled_and_misplaced_realms_are_404() {
    let f = Fixture::new().await;
    let acme = add_realm(&f, "acme").await;
    for uri in [
        realm("unknown", DISCOVERY),
        realm("unknown", ""),
        realm("Acme", DISCOVERY),
        realm("acme", "/telegram/webhook"),
        realm("acme", "/healthz"),
        format!("{PUBLIC_URL}/realms/"),
        format!("{PUBLIC_URL}/realms"),
        // The subdomain tenant is no realm, and a realm no subdomain.
        realm(T, DISCOVERY),
        at("acme", DISCOVERY),
        // Realms live on the apex only.
        at(T, &format!("/realms/acme{DISCOVERY}")),
    ] {
        assert_eq!(
            common::get(&f.app, &uri).await.0,
            StatusCode::NOT_FOUND,
            "{uri}"
        );
    }
    let mut row: entity::tenants::ActiveModel = acme.tenant.into();
    row.disabled = Set(true);
    row.update(&f.db).await.unwrap();
    assert_eq!(
        common::get(&f.app, &realm("acme", DISCOVERY)).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn the_spa_is_served_under_the_realm() {
    let f = Fixture::new().await;
    add_realm(&f, "acme").await;
    let dist = tempfile::tempdir().unwrap();
    std::fs::write(
        dist.path().join("index.html"),
        r#"<html><head><script type="module" src="./assets/i.js"></script></head></html>"#,
    )
    .unwrap();
    std::fs::create_dir(dist.path().join("assets")).unwrap();
    std::fs::write(dist.path().join("assets/i.js"), "export {}").unwrap();
    let app = app::router(
        AppState::new(f.db.clone(), f.config.clone(), true),
        dist.path(),
    );
    let base = realm("acme", "");
    for path in ["", "/", "/index.html", "/admin/users", "/login"] {
        let uri = realm("acme", path);
        let req = Request::get(&uri).body(Body::empty()).unwrap();
        let (status, _, body) = send(&app, req).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert!(
            body.contains(r#"<meta name="oauth-tenant" content="acme" />"#),
            "{body}"
        );
        let meta = format!(r#"<meta name="oauth-tenant-base" content="{base}" />"#);
        assert!(body.contains(&meta), "{body}");
        assert!(body.contains(r#"src="/realms/acme/assets/i.js""#), "{body}");
    }
    let req = Request::get(realm("acme", "/assets/i.js"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, req).await.0, StatusCode::OK);
    // The subdomain tenant: root asset paths, its own origin as base.
    let req = Request::get(at(T, "/login")).body(Body::empty()).unwrap();
    let (_, _, body) = send(&app, req).await;
    assert!(body.contains(r#"src="/assets/i.js""#), "{body}");
    let meta = format!(
        r#"<meta name="oauth-tenant-base" content="{}" />"#,
        at(T, "")
    );
    assert!(body.contains(&meta), "{body}");
}
