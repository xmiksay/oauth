//! Idempotent registration of caller-supplied client secrets (#124): a value
//! the app already holds answers 200 with that secret, without a new row or
//! an audit event.

use crate::common::{
    flow::Fixture,
    mgmt::{app_admin_token, audited, call, post},
};
use axum::http::{Method, StatusCode};
use entity::client_secrets;
use sea_orm::ActiveModelTrait;
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
use serde_json::json;
use uuid::Uuid;

const APPS: &str = "/api/v1/applications";
/// `openssl rand -base64 32`
const SUPPLIED: &str = "mZOWZylKwwVXXPmCV9rrSl3slrjp2bjUIQyc79qbsFo";
const OTHER: &str = "2fWH6CRxNI9OZg3nSFittXX4ugYKS+tHSKM8+Qqf7/I=";

async fn new_app(f: &Fixture, token: &str, client_id: &str) -> (Uuid, String) {
    let body = json!({ "client_id": client_id, "display_name": "Deployer" });
    let (st, app) = post(f, token, APPS, body).await;
    assert_eq!(st, StatusCode::CREATED, "{app}");
    let id: Uuid = app["id"].as_str().unwrap().parse().unwrap();
    (id, format!("{APPS}/{id}/secrets"))
}

async fn rows(f: &Fixture, app_id: Uuid) -> u64 {
    client_secrets::Entity::find()
        .filter(client_secrets::Column::ApplicationId.eq(app_id))
        .count(&f.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn the_same_value_twice_returns_the_existing_secret() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let (app_id, path) = new_app(&f, &token, "deployer").await;

    let first = json!({ "secret": SUPPLIED, "description": "v1", "expires_in_days": 30 });
    let (st, created) = post(&f, &token, &path, first).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");

    // Description and expiry of the repeat are ignored.
    let again = json!({ "secret": SUPPLIED, "description": "v2", "expires_in_days": 90 });
    let (st, existing) = post(&f, &token, &path, again).await;
    assert_eq!(st, StatusCode::OK, "{existing}");
    assert_eq!(existing, created);
    assert!(existing.get("secret").is_none());
    assert!(!existing.to_string().contains(SUPPLIED));
    assert_eq!(existing["description"], "v1");
    assert_eq!(rows(&f, app_id).await, 1);
    assert_eq!(
        audited(&f.db, "application.secret_add", app_id).await.len(),
        1
    );

    // A weak value is still refused before any lookup.
    let (st, body) = post(&f, &token, &path, json!({ "secret": "short" })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    // A new value is a new secret.
    let (st, other) = post(&f, &token, &path, json!({ "secret": OTHER })).await;
    assert_eq!(st, StatusCode::CREATED, "{other}");
    assert_ne!(other["id"], created["id"]);
    assert_eq!(rows(&f, app_id).await, 2);

    // Generated secrets are never matched.
    for _ in 0..2 {
        let (st, generated) = post(&f, &token, &path, json!({})).await;
        assert_eq!(st, StatusCode::CREATED, "{generated}");
        assert!(generated["secret"].is_string());
    }
    assert_eq!(rows(&f, app_id).await, 4);
}

#[tokio::test]
async fn concurrent_identical_registrations_insert_once() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let (app_id, path) = new_app(&f, &token, "deployer").await;
    let body = json!({ "secret": SUPPLIED });
    let ((a, _), (b, _)) = tokio::join!(
        post(&f, &token, &path, body.clone()),
        post(&f, &token, &path, body.clone())
    );
    let mut statuses = [a, b];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CREATED]);
    assert_eq!(rows(&f, app_id).await, 1);
}

#[tokio::test]
async fn another_apps_identical_secret_does_not_match() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let (a_id, a) = new_app(&f, &token, "deployer-a").await;
    let (b_id, b) = new_app(&f, &token, "deployer-b").await;
    let body = json!({ "secret": SUPPLIED });

    let (st, on_a) = post(&f, &token, &a, body.clone()).await;
    assert_eq!(st, StatusCode::CREATED, "{on_a}");
    let (st, on_b) = post(&f, &token, &b, body.clone()).await;
    assert_eq!(st, StatusCode::CREATED, "{on_b}");
    assert_ne!(on_a["id"], on_b["id"]);
    let (st, again) = post(&f, &token, &b, body).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(again["id"], on_b["id"]);
    assert_eq!((rows(&f, a_id).await, rows(&f, b_id).await), (1, 1));
}

#[tokio::test]
async fn a_repeat_succeeds_at_the_cap() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let (app_id, path) = new_app(&f, &token, "deployer").await;
    let (st, created) = post(&f, &token, &path, json!({ "secret": SUPPLIED })).await;
    assert_eq!(st, StatusCode::CREATED);
    // Fill up to the cap of 50 with other secrets.
    let first: uuid::Uuid = created["id"].as_str().unwrap().parse().unwrap();
    let first = entity::client_secrets::Entity::find_by_id(first)
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    for g in 1..=49 {
        entity::client_secrets::ActiveModel {
            id: sea_orm::ActiveValue::Set(uuid::Uuid::now_v7()),
            tenant_id: sea_orm::ActiveValue::Set(first.tenant_id),
            application_id: sea_orm::ActiveValue::Set(first.application_id),
            secret_hash: sea_orm::ActiveValue::Set(oauth_server::secret::hash(&g.to_string())),
            hint: sea_orm::ActiveValue::Set("xxx".into()),
            ..Default::default()
        }
        .insert(&f.db)
        .await
        .unwrap();
    }
    assert_eq!(rows(&f, app_id).await, 50);

    let (st, body) = post(&f, &token, &path, json!({ "secret": OTHER })).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    let (st, existing) = post(&f, &token, &path, json!({ "secret": SUPPLIED })).await;
    assert_eq!(st, StatusCode::OK, "{existing}");
    assert_eq!(existing["id"], created["id"]);
    assert_eq!(rows(&f, app_id).await, 50);
}

#[tokio::test]
async fn an_expired_match_is_a_conflict() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let (app_id, path) = new_app(&f, &token, "deployer").await;
    let (st, created) = post(&f, &token, &path, json!({ "secret": SUPPLIED })).await;
    assert_eq!(st, StatusCode::CREATED);
    crate::common::rows::backdate(
        &f.db,
        "client_secrets",
        "expires_at",
        chrono::Duration::days(1),
        Some(created["id"].as_str().unwrap().parse().unwrap()),
    )
    .await;

    let (st, body) = post(&f, &token, &path, json!({ "secret": SUPPLIED })).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert!(!body.to_string().contains(SUPPLIED));
    assert_eq!(rows(&f, app_id).await, 1);

    // Once the expired secret is deleted the value registers anew.
    let id = created["id"].as_str().unwrap();
    let (st, _) = call(
        &f.app,
        Method::DELETE,
        &format!("{path}/{id}"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, body) = post(&f, &token, &path, json!({ "secret": SUPPLIED })).await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
}
