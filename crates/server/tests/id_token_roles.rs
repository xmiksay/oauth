// Test-only crate: helpers outside `#[test]` fns (e.g. in `common`) panic on
// setup failure by design, which clippy's in-tests allowances don't cover.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! App roles in the ID token and userinfo: the client app's `id_token_roles`
//! (none | assigned) releases its own user roles held directly or via a
//! group, and `roles` as an OIDC scope that releases nothing by itself.
mod common;

use axum::http::{Method, StatusCode};
use common::{
    flow::Fixture,
    mgmt::{
        app_admin_token, app_by_client_id, audited, call, mint_user_token, post, user_with_roles,
    },
    seed::{add_role, assign_role},
};
use entity::enums::{DirectoryRole::GlobalAdmin, IdTokenRoles};
use oauth_server::provision::{self, Options};
use sea_orm::ConnectionTrait;
use serde_json::{Map, Value, json};
use uuid::Uuid;

async fn patch_web(f: &Fixture, body: Value) -> (StatusCode, Value) {
    let token = app_admin_token(f).await;
    let path = format!("/api/v1/applications/{}", f.web.id);
    call(&f.app, Method::PATCH, &path, Some(&token), Some(&body)).await
}

async fn set_web(f: &Fixture, body: Value) {
    let (st, body) = patch_web(f, body).await;
    assert_eq!(st, StatusCode::OK, "{body}");
}

async fn assign_user(f: &Fixture, role: Uuid) {
    f.db.execute_unprepared(&format!(
        "INSERT INTO app_role_assignments (id, tenant_id, resource_application_id, app_role_id, user_id)
         VALUES ('{}', '{}', '{}', '{role}', '{}')",
        Uuid::now_v7(),
        f.tenant.id,
        f.web.id,
        f.user.id
    ))
    .await
    .unwrap();
}

async fn id_claims(f: &Fixture, tokens: &Value) -> Map<String, Value> {
    f.verify_jwt(tokens["id_token"].as_str().unwrap(), "web-app")
        .await
}

async fn userinfo(f: &Fixture, tokens: &Value) -> Value {
    let at = tokens["access_token"].as_str().unwrap();
    let (st, body) = call(&f.app, Method::GET, "/oauth2/userinfo", Some(at), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    body
}

/// web-app roles: `Web.Admin` directly and via Approvers (deduplicated),
/// `Web.Reader` via Approvers, `Web.Daemon` (application only) via
/// Approvers. (Approvers also holds orders' `Orders.Approver`: another app.)
async fn seed_roles(f: &Fixture) {
    let admin = add_role(&f.db, &f.web, "Web.Admin", "user").await;
    let reader = add_role(&f.db, &f.web, "Web.Reader", "user").await;
    let daemon = add_role(&f.db, &f.web, "Web.Daemon", "application").await;
    assign_user(f, admin).await;
    for role in [admin, reader, daemon] {
        assign_role(&f.db, &f.web, role, Some(f.group), None).await;
    }
}

#[tokio::test]
async fn none_is_the_default_even_with_the_roles_scope() {
    let f = Fixture::new().await;
    seed_roles(&f).await;
    let (_, tokens) = f.web_tokens("openid roles", "ann@example.com").await;
    let granted: Vec<&str> = tokens["scope"].as_str().unwrap().split(' ').collect();
    assert!(granted.contains(&"roles"), "{tokens}");
    assert!(id_claims(&f, &tokens).await.get("roles").is_none());
    assert!(userinfo(&f, &tokens).await.get("roles").is_none());
}

#[tokio::test]
async fn assigned_lists_the_clients_user_roles() {
    let f = Fixture::new().await;
    seed_roles(&f).await;
    set_web(&f, json!({ "id_token_roles": "assigned" })).await;
    // No `roles` scope needed: the app option alone decides.
    let (_, tokens) = f
        .web_tokens(
            "openid offline_access api://orders/Orders.Read",
            "ann@example.com",
        )
        .await;
    let roles = json!(["Web.Admin", "Web.Reader"]);
    assert_eq!(id_claims(&f, &tokens).await["roles"], roles);
    // The access token still follows the resource (orders' roles).
    let at = f
        .verify_jwt(tokens["access_token"].as_str().unwrap(), "api://orders")
        .await;
    assert_eq!(at["roles"], json!(["Orders.Approver"]));

    // Refresh-issued ID tokens carry them too.
    let (st, refreshed) = f
        .refresh(tokens["refresh_token"].as_str().unwrap(), None)
        .await;
    assert_eq!(st, StatusCode::OK, "{refreshed}");
    assert_eq!(id_claims(&f, &refreshed).await["roles"], roles);

    // Userinfo matches the ID token, reading the option at call time.
    let (_, tokens) = f.web_tokens("openid", "ann@example.com").await;
    assert_eq!(id_claims(&f, &tokens).await["roles"], roles);
    assert_eq!(userinfo(&f, &tokens).await["roles"], roles);
    set_web(&f, json!({ "id_token_roles": "none" })).await;
    assert!(userinfo(&f, &tokens).await.get("roles").is_none());
}

#[tokio::test]
async fn assigned_without_roles_releases_no_claim() {
    let f = Fixture::new().await;
    set_web(&f, json!({ "id_token_roles": "assigned" })).await;
    let (_, tokens) = f.web_tokens("openid", "ann@example.com").await;
    assert!(id_claims(&f, &tokens).await.get("roles").is_none());
    assert!(userinfo(&f, &tokens).await.get("roles").is_none());
}

#[tokio::test]
async fn id_token_roles_is_validated_audited_and_shown() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let path = format!("/api/v1/applications/{}", f.web.id);
    let (st, app) = call(&f.app, Method::GET, &path, Some(&token), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(app["id_token_roles"], "none", "the default");

    for bad in ["all", "Assigned", ""] {
        let (st, _) = patch_web(&f, json!({ "id_token_roles": bad })).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (st, app) = patch_web(&f, json!({ "id_token_roles": "assigned" })).await;
    assert_eq!(st, StatusCode::OK, "{app}");
    assert_eq!(app["id_token_roles"], "assigned");
    set_web(&f, json!({ "id_token_roles": "assigned" })).await;
    assert_eq!(
        audited(&f.db, "application.update", f.web.id).await,
        [json!({ "client_id": "web-app", "fields": ["id_token_roles"] })],
        "unchanged values aren't audited"
    );

    let create = json!({ "display_name": "ArgoCD", "id_token_roles": "assigned" });
    let (st, app) = post(&f, &token, "/api/v1/applications", create).await;
    assert_eq!(st, StatusCode::CREATED, "{app}");
    assert_eq!(app["id_token_roles"], "assigned");
}

#[tokio::test]
async fn id_token_roles_is_not_editable_on_builtin_apps() {
    let f = Fixture::new().await;
    let ga = user_with_roles(&f.db, f.tenant.id, "ga@example.com", &[GlobalAdmin]).await;
    let ga = mint_user_token(&f.db, &f.config, &f.tenant, &ga).await;
    let portal = app_by_client_id(&f.db, f.tenant.id, "admin-portal").await;
    let path = format!("/api/v1/applications/{}", portal.id);
    let body = json!({ "id_token_roles": "assigned" });
    let (st, _) = call(&f.app, Method::PATCH, &path, Some(&ga), Some(&body)).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let row = app_by_client_id(&f.db, f.tenant.id, "admin-portal").await;
    assert_eq!(row.id_token_roles, IdTokenRoles::None);
    assert!(
        audited(&f.db, "application.update", portal.id)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn roles_is_an_advertised_oidc_scope_and_no_resource_scope_value() {
    let f = Fixture::new().await;
    let (st, text) = common::get(&f.app, "/.well-known/openid-configuration").await;
    assert_eq!(st, StatusCode::OK);
    let meta: Value = serde_json::from_str(&text).unwrap();
    let supported = meta["scopes_supported"].as_array().unwrap();
    assert!(supported.contains(&json!("roles")), "{meta}");
    let claims = meta["claims_supported"].as_array().unwrap();
    assert!(claims.contains(&json!("roles")), "{meta}");

    let token = app_admin_token(&f).await;
    let path = format!("/api/v1/applications/{}/scopes", f.orders.id);
    for value in ["roles", "Roles"] {
        let (st, body) = post(&f, &token, &path, json!({ "value": value })).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{value}: {body}");
    }
    let (st, body) = post(&f, &token, &path, json!({ "value": "Roles.Read" })).await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
}

fn argocd_yaml(id_token_roles: &str) -> String {
    format!(
        "tenant: contoso\napplications:\n  - client_id: argocd\n    display_name: ArgoCD\n    \
         id_token_roles: {id_token_roles}\n"
    )
}

async fn try_apply(f: &Fixture, yaml: &str) -> anyhow::Result<Vec<String>> {
    let spec = provision::parse(yaml)?;
    let env = |_: &str| -> Option<String> { None };
    let options = Options { dry_run: false };
    Ok(provision::run(&f.db, &f.config, &spec, &options, &env)
        .await?
        .changes)
}

#[tokio::test]
async fn id_token_roles_is_declarable_in_apply() {
    let f = Fixture::new().await;
    let first = argocd_yaml("assigned");
    assert_eq!(
        try_apply(&f, &first).await.unwrap(),
        ["+ application argocd"]
    );
    let row = app_by_client_id(&f.db, f.tenant.id, "argocd").await;
    assert_eq!(row.id_token_roles, IdTokenRoles::Assigned);
    assert!(try_apply(&f, &first).await.unwrap().is_empty());

    let changes = try_apply(&f, &argocd_yaml("none")).await.unwrap();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert!(
        changes[0].contains("id_token_roles: 'assigned' -> 'none'"),
        "{changes:?}"
    );
    let row = app_by_client_id(&f.db, f.tenant.id, "argocd").await;
    assert_eq!(row.id_token_roles, IdTokenRoles::None);
    // The API's validation applies.
    assert!(try_apply(&f, &argocd_yaml("all")).await.is_err());
}
