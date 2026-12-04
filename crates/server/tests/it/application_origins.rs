//! The CORS origin index `application_origins` follows every app write:
//! management API create / PATCH of each field the derivation reads, delete,
//! `oauth apply` (create, change, prune), the built-in SPAs' startup
//! rewrite, and the startup backfill of apps written before the index.

use crate::common::{
    flow::Fixture,
    mgmt::{app_admin_token, app_by_client_id, call},
};

use std::collections::BTreeSet;

use axum::http::{Method, StatusCode};
use entity::{application_origins, applications};
use oauth_server::{
    cors, db,
    directory::builtin_apps::ADMIN_PORTAL,
    provision::{self, Options},
};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter};
use serde_json::{Value, json};
use uuid::Uuid;

async fn indexed(f: &Fixture, app_id: Uuid) -> BTreeSet<String> {
    application_origins::Entity::find()
        .filter(application_origins::Column::ApplicationId.eq(app_id))
        .all(&f.db)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.origin)
        .collect()
}

/// The app's rows are exactly its derived origins; returns them.
async fn in_sync(f: &Fixture, app_id: Uuid) -> BTreeSet<String> {
    let app = applications::Entity::find_by_id(app_id)
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    let derived: BTreeSet<String> = cors::effective_origins(&app).into_iter().collect();
    assert_eq!(indexed(f, app_id).await, derived, "{}", app.client_id);
    derived
}

fn set(origins: &[&str]) -> BTreeSet<String> {
    origins.iter().map(|o| (*o).to_owned()).collect()
}

#[tokio::test]
async fn management_api_writes_keep_the_index() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let body = json!({
        "display_name": "Indexed SPA",
        "client_type": "public",
        "redirect_uris": ["https://spa.example/cb"],
        "web_origins": ["https://extra.example"],
    });
    let (st, app) = call(
        &f.app,
        Method::POST,
        "/api/v1/applications",
        Some(&token),
        Some(&body),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{app}");
    let id: Uuid = app["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        in_sync(&f, id).await,
        set(&["https://extra.example", "https://spa.example"])
    );

    let path = format!("/api/v1/applications/{id}");
    let patch = |body: Value| {
        let (app, path, token) = (f.app.clone(), path.clone(), token.clone());
        async move {
            let (st, out) = call(&app, Method::PATCH, &path, Some(&token), Some(&body)).await;
            assert_eq!(st, StatusCode::OK, "{body}: {out}");
        }
    };
    patch(json!({ "web_origins": ["https://other.example:8443"] })).await;
    assert_eq!(
        in_sync(&f, id).await,
        set(&["https://other.example:8443", "https://spa.example"])
    );
    patch(json!({ "redirect_uris": ["https://moved.example/cb", "http://127.0.0.1/cb"] })).await;
    assert_eq!(
        in_sync(&f, id).await,
        set(&[
            "https://other.example:8443",
            "https://moved.example",
            "http://127.0.0.1"
        ])
    );
    patch(json!({
        "allow_localhost_redirect": true,
        "redirect_uris": ["https://moved.example/cb", "http://localhost:8250/cb"],
    }))
    .await;
    assert!(in_sync(&f, id).await.contains("http://localhost:8250"));
    patch(
        json!({ "allow_localhost_redirect": false, "redirect_uris": ["https://moved.example/cb"] }),
    )
    .await;
    assert!(!in_sync(&f, id).await.contains("http://localhost:8250"));
    // Post-logout URIs don't feed CORS: nothing changes.
    let before = indexed(&f, id).await;
    patch(json!({ "post_logout_redirect_uris": ["https://bye.example/"] })).await;
    assert_eq!(in_sync(&f, id).await, before);
    assert!(
        cors::tenant_allows(&f.db, f.tenant.id, "https://moved.example")
            .await
            .unwrap()
    );

    let (st, _) = call(&f.app, Method::DELETE, &path, Some(&token), None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(indexed(&f, id).await.is_empty());
    assert!(
        !cors::tenant_allows(&f.db, f.tenant.id, "https://moved.example")
            .await
            .unwrap()
    );
}

async fn apply(f: &Fixture, yaml: &str) {
    let spec = provision::parse(yaml).unwrap();
    provision::run(
        &f.db,
        &f.config,
        &spec,
        &Options { dry_run: false },
        &|_: &str| None,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn apply_keeps_the_index() {
    let f = Fixture::new().await;
    let declared = |origin: &str, redirect: &str| {
        format!(
            "tenant: contoso
applications:
  - client_id: applied-spa
    display_name: Applied
    client_type: public
    redirect_uris: [{redirect}]
    web_origins: [{origin}]
"
        )
    };
    apply(&f, &declared("https://a.example", "https://cb.example/cb")).await;
    let app = app_by_client_id(&f.db, f.tenant.id, "applied-spa").await;
    assert_eq!(
        in_sync(&f, app.id).await,
        set(&["https://a.example", "https://cb.example"])
    );
    apply(&f, &declared("https://b.example", "https://cb2.example/cb")).await;
    assert_eq!(
        in_sync(&f, app.id).await,
        set(&["https://b.example", "https://cb2.example"])
    );
    // No longer declared: the managed app is pruned, its rows cascade.
    apply(&f, "tenant: contoso\n").await;
    assert!(indexed(&f, app.id).await.is_empty());
}

#[tokio::test]
async fn startup_rewrites_builtin_spas_and_backfills_the_index() {
    let f = Fixture::new().await;
    let portal = app_by_client_id(&f.db, f.tenant.id, ADMIN_PORTAL).await;
    let current = in_sync(&f, portal.id).await;
    // A stale built-in redirect URI (an earlier PUBLIC_URL), indexed as such.
    let mut row: applications::ActiveModel = portal.clone().into();
    row.redirect_uris = Set(vec!["https://old.example/admin/callback".into()].into());
    row.update(&f.db).await.unwrap();
    assert_eq!(in_sync(&f, portal.id).await, set(&["https://old.example"]));

    // Rows lost (a database from before the index): startup fills them.
    application_origins::Entity::delete_many()
        .filter(application_origins::Column::ApplicationId.eq(f.spa.id))
        .exec(&f.db)
        .await
        .unwrap();
    assert!(indexed(&f, f.spa.id).await.is_empty());

    db::migrate_and_reconcile(&f.db, &f.config).await.unwrap();
    assert_eq!(in_sync(&f, portal.id).await, current);
    assert!(!in_sync(&f, f.spa.id).await.is_empty());
    // A second start changes nothing.
    db::migrate_and_reconcile(&f.db, &f.config).await.unwrap();
    assert_eq!(in_sync(&f, portal.id).await, current);
}
