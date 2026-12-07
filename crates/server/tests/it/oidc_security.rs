//! Browser binding of login transactions, security headers, malformed
//! input, schema rules and the authorize rate limit.

use crate::common;

use crate::common::{
    ORIGIN,
    browser::{authorize_url, query_of, send},
    flow::{Fixture, PASSWORD, WEB_CB},
    mgmt::{app_admin_token, call, post},
    seed::add_app,
};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use entity::{
    applications,
    enums::{AccessTokenFormat, ClientType, SigningAlg},
};
use oauth_server::{
    api::validate,
    provision::{self, Options},
};
use sea_orm::EntityTrait;

const APPS: &str = "/api/v1/applications";
use serde_json::{Value, json};

#[tokio::test]
async fn login_transaction_is_bound_to_the_starting_browser() {
    let f = Fixture::new().await;
    let mut victim = f.browser();
    let tx = victim
        .authorize(&authorize_url(
            "web-app",
            WEB_CB,
            "openid api://orders/Orders.Read",
            &[],
        ))
        .await
        .unwrap();
    assert!(victim.cookies.contains_key("__Host-oauth_tx"));
    let creds = json!({ "email": "ann@example.com", "password": PASSWORD });

    // Another browser (no / a different binding cookie) can't see or drive it.
    let mut attacker = f.browser();
    assert_eq!(
        attacker.get(&format!("/api/authn/tx/{tx}")).await.0,
        StatusCode::NOT_FOUND
    );
    let (status, resp) = attacker.step(&tx, "password", creds.clone()).await;
    assert_eq!(
        (status, resp["error"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    attacker
        .cookies
        .insert("__Host-oauth_tx".into(), "x".repeat(43));
    assert_eq!(
        attacker.get(&format!("/api/authn/tx/{tx}")).await.0,
        StatusCode::NOT_FOUND
    );

    // The victim signs in; the attacker still can't approve consent for them.
    let (status, resp) = victim.step(&tx, "password", creds).await;
    assert_eq!(
        (status, resp["step"].as_str()),
        (StatusCode::OK, Some("consent"))
    );
    let approve = json!({ "approve": true, "scopes": ["Orders.Read"] });
    let (status, _) = attacker.step(&tx, "consent", approve.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!attacker.has_session());
    let (status, resp) = victim.step(&tx, "consent", approve).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert!(victim.has_session());
}

#[tokio::test]
async fn security_headers_on_every_route() {
    let f = Fixture::new().await;
    let authorize = authorize_url("web-app", WEB_CB, "openid", &[]);
    for path in [
        "/login".to_owned(),
        authorize,
        "/api/authn/tx/x".to_owned(),
        "/healthz".into(),
    ] {
        let (_, headers, _) = send(&f.app, Request::get(&path).body(Body::empty()).unwrap()).await;
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY", "{path}");
        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            oauth_server::headers::CONTENT_SECURITY_POLICY,
            "{path}"
        );
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer", "{path}");
    }
    let (_, headers, _) = f
        .post_form("/oauth2/token", &[("grant_type", "x")], None)
        .await;
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
}

#[tokio::test]
async fn malformed_login_bodies_get_json_errors() {
    let f = Fixture::new().await;
    let mut browser = f.browser();
    let tx = browser
        .authorize(&authorize_url("web-app", WEB_CB, "openid", &[]))
        .await
        .unwrap();
    let path = format!("/api/authn/tx/{tx}/password");
    for body in ["{not json", r#"{"email": "a@b.c"}"#, "[]"] {
        let req = Request::post(&path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, ORIGIN)
            .body(Body::from(body))
            .unwrap();
        let (status, _, text) = browser.request(req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {text}");
        let json: Value = serde_json::from_str(&text).expect("JSON error body");
        assert_eq!(json["error"], "invalid_request");
    }
}

/// `api://X` names the app whose client_id is X, so no other app may claim
/// it (`api://web-app/...` would name two apps). The schema can't express
/// the rule portably; every write path refuses it: the management API
/// (create and PATCH, any scheme case) and `oauth apply`.
#[tokio::test]
async fn api_identifier_uri_must_name_the_apps_own_client_id() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let create = |client_id: &str, uri: &str| {
        let body =
            json!({ "client_id": client_id, "display_name": client_id, "identifier_uri": uri });
        post(&f, &token, APPS, body)
    };
    for uri in ["api://web-app", "API://web-app", "Api://squatter"] {
        let (status, body) = create("squatter", uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
    }
    let (status, hr) = create("hr", "api://hr").await;
    assert_eq!(status, StatusCode::CREATED, "{hr}");
    let (status, billing) = create("billing", "https://billing.example/api").await;
    assert_eq!(status, StatusCode::CREATED, "{billing}");
    let path = format!("{APPS}/{}", billing["id"].as_str().unwrap());
    for uri in ["api://web-app", "API://billing", "api://hr"] {
        let body = json!({ "identifier_uri": uri });
        let (status, out) = call(&f.app, Method::PATCH, &path, Some(&token), Some(&body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {out}");
    }
    for (client, uri) in [("squatter", "api://web-app"), ("billing", "API://billing")] {
        let yaml = format!(
            "tenant: contoso\napplications:\n  - client_id: {client}\n    \
             display_name: X\n    identifier_uri: {uri}\n"
        );
        let spec = provision::parse(&yaml).unwrap();
        let err = provision::run(
            &f.db,
            &f.config,
            &spec,
            &Options { dry_run: false },
            &|_| None,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("identifier_uri"), "{err:#}");
    }
    // Nothing got through any path, and the built-in API keeps its own.
    let apps = applications::Entity::find().all(&f.db).await.unwrap();
    for app in &apps {
        if let Some(uri) = &app.identifier_uri {
            assert!(
                validate::identifier_uri(uri, &app.client_id).is_ok(),
                "{uri}"
            );
        }
    }
    let app = add_app(
        &f.db,
        f.tenant.id,
        "plain",
        ClientType::Confidential,
        None,
        AccessTokenFormat::Jwt,
        SigningAlg::Rs256,
    )
    .await;
    assert_eq!(oauth_server::oidc::scope::audience(&app), "api://plain");
}

#[tokio::test]
async fn authorize_is_rate_limited_per_ip() {
    let f = Fixture::new().await;
    let mut browser = f.browser();
    let url = authorize_url("web-app", WEB_CB, "openid", &[]);
    for _ in 0..60 {
        browser.authorize(&url).await.unwrap();
    }
    let (status, _, body) = browser.get(&url).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["error"], "rate_limited");
    // Errors that need no transaction (e.g. prompt=none) are not limited.
    let none = authorize_url("web-app", WEB_CB, "openid", &[("prompt", "none")]);
    assert!(browser.authorize(&none).await.is_err());
}

#[tokio::test]
async fn parallel_sign_ins_in_two_tabs_both_complete() {
    let f = Fixture::new().await;
    let mut browser = f.browser();
    let url = authorize_url("web-app", WEB_CB, "openid", &[]);
    let tab1 = browser.authorize(&url).await.unwrap();
    let tab2 = browser.authorize(&url).await.unwrap();
    let first = browser.complete_login(&tab1, "ann@example.com").await;
    assert!(first.starts_with(WEB_CB), "{first}");
    // Finishing tab 1 must not orphan tab 2.
    let second = browser.complete_login(&tab2, "ann@example.com").await;
    assert!(second.starts_with(WEB_CB), "{second}");
}

#[tokio::test]
async fn a_session_does_not_cross_tenants() {
    let f = Fixture::new().await;
    oauth_server::directory::create_tenant(
        &f.db,
        &f.config,
        oauth_server::directory::NewTenant {
            slug: "fabrikam",
            display_name: "Fabrikam",
        },
    )
    .await
    .unwrap();
    let (mut browser, _) = f.web_tokens("openid", "ann@example.com").await;
    assert!(browser.has_session());
    // The jar is shared across hosts, so contoso's live session cookie is
    // presented on fabrikam's host (cookie names no longer carry the tenant).
    let callback = common::at("fabrikam", "/admin/callback");
    let path = authorize_url("admin-portal", &callback, "openid", &[("prompt", "none")]);
    let redirect = browser
        .authorize(&common::at("fabrikam", &path))
        .await
        .unwrap_err();
    assert!(redirect.starts_with(&callback), "{redirect}");
    assert_eq!(query_of(&redirect)["error"], "login_required");
    // The same session still works at home.
    let home = authorize_url("web-app", WEB_CB, "openid", &[("prompt", "none")]);
    let redirect = browser.authorize(&home).await.unwrap_err();
    assert!(query_of(&redirect).contains_key("code"), "{redirect}");
}
