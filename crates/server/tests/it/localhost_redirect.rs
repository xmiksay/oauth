//! `allow_localhost_redirect` (#122): public clients may opt in to
//! `http://localhost` redirect URIs, which then follow the `127.0.0.1`
//! loopback rules (any port at authorize, path must match). Management API
//! rules, authorize, CORS. `oauth apply`: `localhost_redirect_apply`.

use crate::common::{
    browser::{authorize_url, query_of},
    cors::{assert_cors, request},
    flow::{Fixture, SPA_CB},
    mgmt::{
        app_admin_token, app_by_client_id, audited, call, mint_user_token, post, user_with_roles,
    },
};
use axum::http::{Method, StatusCode, header};
use entity::enums::DirectoryRole::GlobalAdmin;
use oauth_server::directory::builtin_apps::ADMIN_PORTAL;
use sea_orm::{EntityTrait, QueryFilter};
use serde_json::{Value, json};
use uuid::Uuid;

const LOCAL: &str = "http://localhost/cb";

async fn patch(f: &Fixture, token: &str, id: Uuid, body: Value) -> (StatusCode, Value) {
    let path = format!("/api/v1/applications/{id}");
    call(&f.app, Method::PATCH, &path, Some(token), Some(&body)).await
}

/// Enables it on `spa-app` and registers [`LOCAL`] in one PATCH.
async fn enable(f: &Fixture) -> Value {
    let token = app_admin_token(f).await;
    let body = json!({ "allow_localhost_redirect": true, "redirect_uris": [SPA_CB, LOCAL] });
    let (status, app) = patch(f, &token, f.spa.id, body).await;
    assert_eq!(status, StatusCode::OK, "{app}");
    app
}

#[tokio::test]
async fn http_localhost_is_refused_by_default() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let path = format!("/api/v1/applications/{}", f.spa.id);
    let (_, app) = call(&f.app, Method::GET, &path, Some(&token), None).await;
    assert_eq!(app["allow_localhost_redirect"], false);
    let body = json!({ "redirect_uris": ["http://localhost:8250/cb"] });
    let (status, err) = patch(&f, &token, f.spa.id, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        err.to_string().contains("allow_localhost_redirect"),
        "{err}"
    );
    // Not even as a sign-out target.
    let body = json!({ "post_logout_redirect_uris": [LOCAL] });
    assert_eq!(
        patch(&f, &token, f.spa.id, body).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn enabled_localhost_matches_any_port_but_only_its_path() {
    let f = Fixture::new().await;
    let app = enable(&f).await;
    assert_eq!(app["allow_localhost_redirect"], true);
    let events = audited(&f.db, "application.update", f.spa.id).await;
    assert_eq!(
        events[0]["fields"],
        json!(["redirect_uris", "allow_localhost_redirect"])
    );

    let requested = "http://localhost:8250/cb";
    let url = authorize_url("spa-app", requested, "openid", &[]);
    let mut browser = f.browser();
    let tx = browser.authorize(&url).await.unwrap();
    let redirect = browser.complete_login(&tx, "ann@example.com").await;
    assert!(
        redirect.starts_with("http://localhost:8250/cb?"),
        "{redirect}"
    );
    let code = query_of(&redirect)["code"].clone();
    let (status, tokens) = f.redeem(&f.spa, None, &code, requested).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");

    // Another path (or host spelling) is never redirected to.
    for other in [
        "http://localhost:8250/other",
        "http://localhost.:8250/cb",
        "http://sub.localhost:8250/cb",
        "https://localhost:8250/cb",
    ] {
        let url = authorize_url("spa-app", other, "openid", &[]);
        let (status, location, _) = f.browser().get(&url).await;
        assert_eq!(
            (status, location),
            (StatusCode::BAD_REQUEST, None),
            "{other}"
        );
    }
}

#[tokio::test]
async fn turning_it_off_needs_the_localhost_uris_gone() {
    let f = Fixture::new().await;
    enable(&f).await;
    let token = app_admin_token(&f).await;
    let off = json!({ "allow_localhost_redirect": false });
    let (status, err) = patch(&f, &token, f.spa.id, off.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    // Same for a post-logout URI.
    let body = json!({ "redirect_uris": [SPA_CB], "post_logout_redirect_uris": [LOCAL] });
    assert_eq!(patch(&f, &token, f.spa.id, body).await.0, StatusCode::OK);
    assert_eq!(
        patch(&f, &token, f.spa.id, off).await.0,
        StatusCode::BAD_REQUEST
    );
    // Removing them in the same PATCH works.
    let body = json!({ "allow_localhost_redirect": false, "post_logout_redirect_uris": [] });
    let (status, app) = patch(&f, &token, f.spa.id, body).await;
    assert_eq!(status, StatusCode::OK, "{app}");
    assert_eq!(app["allow_localhost_redirect"], false);
    let url = authorize_url("spa-app", "http://localhost:8250/cb", "openid", &[]);
    assert_eq!(f.browser().get(&url).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn only_public_clients_may_opt_in() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let on = json!({ "allow_localhost_redirect": true });
    let (status, err) = patch(&f, &token, f.web.id, on).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    let conf = json!({ "display_name": "C", "allow_localhost_redirect": true });
    let apps = "/api/v1/applications";
    assert_eq!(
        post(&f, &token, apps, conf).await.0,
        StatusCode::BAD_REQUEST
    );
    let public = json!({
        "display_name": "CLI",
        "client_type": "public",
        "allow_localhost_redirect": true,
        "redirect_uris": ["http://localhost:8085/auth/callback"],
    });
    let (status, app) = post(&f, &token, apps, public).await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    assert_eq!(app["allow_localhost_redirect"], true);
    // The DB backs the rule up.
    let refused = entity::applications::Entity::update_many()
        .col_expr(
            entity::applications::Column::AllowLocalhostRedirect,
            sea_orm::sea_query::Expr::value(true),
        )
        .filter(sea_orm::ColumnTrait::eq(
            &entity::applications::Column::Id,
            f.web.id,
        ))
        .exec(&f.db)
        .await;
    assert!(refused.is_err());
}

#[tokio::test]
async fn it_is_a_credential_change() {
    let f = Fixture::new().await;
    let aa = app_admin_token(&f).await;
    let ga = user_with_roles(&f.db, f.tenant.id, "ga@example.com", &[GlobalAdmin]).await;
    let ga = mint_user_token(&f.db, &f.config, &f.tenant, &ga).await;
    // Built-in apps never opt in, not even through a GlobalAdmin.
    let portal = app_by_client_id(&f.db, f.tenant.id, ADMIN_PORTAL).await;
    let on = json!({ "allow_localhost_redirect": true });
    assert_eq!(
        patch(&f, &ga, portal.id, on.clone()).await.0,
        StatusCode::FORBIDDEN
    );

    // An app holding management API access: GlobalAdmin only.
    let api = app_by_client_id(&f.db, f.tenant.id, "management-api").await;
    let path = format!("/api/v1/applications/{}/roles", api.id);
    let (_, roles) = call(&f.app, Method::GET, &path, Some(&ga), None).await;
    let rw = roles["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["value"] == "Directory.ReadWrite.All")
        .unwrap()["id"]
        .clone();
    let assign =
        json!({ "app_role_id": rw, "principal_type": "application", "principal_id": f.spa.id });
    let (status, body) = post(&f, &ga, "/api/v1/role-assignments", assign).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        patch(&f, &aa, f.spa.id, on.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(patch(&f, &ga, f.spa.id, on).await.0, StatusCode::OK);
}

/// Like the loopback IPs: a public client's localhost redirect URI lends
/// CORS its exact origin (registered port or none), only while opted in.
#[tokio::test]
async fn localhost_redirect_origins_count_for_cors_while_opted_in() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let body = json!({
        "allow_localhost_redirect": true,
        "redirect_uris": [SPA_CB, "http://localhost:5173/cb"],
    });
    let (status, app) = patch(&f, &token, f.spa.id, body).await;
    assert_eq!(status, StatusCode::OK, "{app}");
    assert!(
        app["effective_web_origins"]
            .as_array()
            .unwrap()
            .contains(&json!("http://localhost:5173")),
        "{app}"
    );
    for (origin, allowed) in [
        ("http://localhost:5173", Some("http://localhost:5173")),
        ("http://localhost:9999", None),
        ("http://localhost", None),
        ("http://localhost.:5173", None),
    ] {
        let (_, headers) = request(
            &f,
            Method::GET,
            "/discovery/keys",
            &[(header::ORIGIN, origin)],
            None,
        )
        .await;
        assert_cors(&headers, allowed, origin);
    }
    // Explicit web origins keep the IP-only rule.
    let body = json!({ "web_origins": ["http://localhost:5173"] });
    assert_eq!(
        patch(&f, &token, f.spa.id, body).await.0,
        StatusCode::BAD_REQUEST
    );
    // The origin follows the setting, not just the stored URI.
    entity::applications::Entity::update_many()
        .col_expr(
            entity::applications::Column::AllowLocalhostRedirect,
            sea_orm::sea_query::Expr::value(false),
        )
        .filter(sea_orm::ColumnTrait::eq(
            &entity::applications::Column::Id,
            f.spa.id,
        ))
        .exec(&f.db)
        .await
        .unwrap();
    let (_, headers) = request(
        &f,
        Method::GET,
        "/discovery/keys",
        &[(header::ORIGIN, "http://localhost:5173")],
        None,
    )
    .await;
    assert_cors(&headers, None, "after opting out");
}
