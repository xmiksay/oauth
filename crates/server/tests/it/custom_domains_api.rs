//! Creating tenants on custom hosts: `placement` + `host` on
//! `POST /api/v1/tenants` and bootstrap's `--tenant-host` — host
//! validation (400), one root tenant per host (409), fixed afterwards.

use axum::http::{Method, StatusCode};
use entity::enums::TenantPlacement::{self, Custom, CustomRealm};
use oauth_server::{
    bootstrap::{self, TenantOptions},
    directory,
};
use serde_json::{Value, json};

use crate::common::{self, at, flow::Fixture, mgmt::call, tenant_users::setup_on};

const DISCOVERY: &str = "/.well-known/openid-configuration";

async fn create(
    f: &Fixture,
    token: &str,
    slug: &str,
    placement: &str,
    host: Option<&str>,
) -> (StatusCode, Value) {
    let mut body = json!({
        "slug": slug,
        "display_name": slug,
        "admin_email": "a@b.c",
        "placement": placement,
    });
    if let Some(h) = host {
        body["host"] = json!(h);
    }
    call(
        &f.app,
        Method::POST,
        &at("system", "/api/v1/tenants"),
        Some(token),
        Some(&body),
    )
    .await
}

async fn exists(f: &Fixture, slug: &str) -> bool {
    directory::find_tenant_by_slug(&f.db, slug)
        .await
        .unwrap()
        .is_some()
}

#[tokio::test]
async fn the_tenants_api_creates_custom_tenants() {
    let (f, _system, _root, token) = setup_on(Fixture::new().await).await;
    let (status, out) = create(&f, &token, "acme", "custom", Some("login.acme.test")).await;
    assert_eq!(status, StatusCode::CREATED, "{out}");
    let t = &out["tenant"];
    assert_eq!(t["placement"], "custom");
    assert_eq!(t["host"], "login.acme.test");
    assert_eq!(t["base_url"], "https://login.acme.test");
    assert_eq!(t["origin"], "https://login.acme.test");
    let (status, out) = create(
        &f,
        &token,
        "globex",
        "custom_realm",
        Some("login.acme.test"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{out}");
    let t = &out["tenant"];
    assert_eq!(t["base_url"], "https://login.acme.test/realms/globex");
    assert_eq!(t["origin"], "https://login.acme.test");
    for base in [
        "https://login.acme.test",
        "https://login.acme.test/realms/globex",
    ] {
        let (status, doc) = common::get(&f.app, &format!("{base}{DISCOVERY}")).await;
        assert_eq!(status, StatusCode::OK, "{base}: {doc}");
    }
    // Hosts derived from PUBLIC_URL are reported as null.
    let (_, out) = create(&f, &token, "initech", "subdomain", None).await;
    assert_eq!(out["tenant"]["host"], Value::Null);

    // One root tenant per host, any number of realm tenants.
    let (status, out) = create(&f, &token, "dup", "custom", Some("login.acme.test")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{out}");
    assert!(!exists(&f, "dup").await);
    let (status, out) = create(&f, &token, "hooli", "custom_realm", Some("login.acme.test")).await;
    assert_eq!(status, StatusCode::CREATED, "{out}");
}

#[tokio::test]
async fn invalid_custom_hosts_are_400() {
    let (f, _system, _root, token) = setup_on(Fixture::new().await).await;
    let cases = [
        ("custom", Some("Login.acme.test")),
        ("custom", Some("login.acme.test:443")),
        ("custom", Some("login.acme.test.")),
        ("custom", Some("bücher.test")),
        ("custom", Some("under_score.test")),
        ("custom", Some("acme")),
        ("custom", Some("10.0.0.1")),
        ("custom", Some("")),
        // PUBLIC_URL's host and names under it belong to the derived
        // placements.
        ("custom", Some("id.example.test")),
        ("custom_realm", Some("id.example.test")),
        ("custom", Some("acme.id.example.test")),
        ("custom_realm", Some("a.b.id.example.test")),
        // A host comes with, and only with, a custom placement.
        ("custom", None),
        ("custom_realm", None),
        ("subdomain", Some("login.acme.test")),
        ("apex_realm", Some("login.acme.test")),
    ];
    for (i, (placement, host)) in cases.into_iter().enumerate() {
        let slug = format!("bad{i}");
        let (status, out) = create(&f, &token, &slug, placement, host).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{placement} {host:?}: {out}"
        );
        assert!(!exists(&f, &slug).await);
    }
}

#[tokio::test]
async fn the_host_cannot_be_changed() {
    let (f, _system, _root, token) = setup_on(Fixture::new().await).await;
    let (status, _) = create(&f, &token, "acme", "custom", Some("login.acme.test")).await;
    assert_eq!(status, StatusCode::CREATED);
    let path = at("system", "/api/v1/tenants/acme");
    let body = json!({ "host": "other.acme.test" });
    let (status, out) = call(&f.app, Method::PATCH, &path, Some(&token), Some(&body)).await;
    assert!(status.is_client_error(), "{status} {out}");
    let (_, out) = call(&f.app, Method::GET, &path, Some(&token), None).await;
    assert_eq!(out["host"], "login.acme.test");
}

fn opts(placement: Option<TenantPlacement>, host: Option<&str>) -> bootstrap::Options {
    bootstrap::Options {
        admin_email: Some("boss@example.com".into()),
        tenant: Some(TenantOptions {
            slug: "acme".into(),
            display_name: None,
            placement,
            host: host.map(str::to_owned),
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn bootstrap_creates_a_custom_tenant() {
    let f = Fixture::new().await;
    // Validated like the API: nothing is created.
    for (placement, host) in [
        (Some(Custom), Some("acme.id.example.test")),
        (Some(Custom), Some("Login.acme.test")),
        (Some(Custom), None),
        (None, Some("login.acme.test")),
    ] {
        let run = bootstrap::run(&f.db, &f.config, &opts(placement, host)).await;
        assert!(run.is_err(), "{placement:?} {host:?}");
        assert!(!exists(&f, "acme").await);
    }
    let report = bootstrap::run(
        &f.db,
        &f.config,
        &opts(Some(Custom), Some("login.acme.test")),
    )
    .await
    .unwrap();
    assert!(report.tenant_created);
    let acme = directory::find_tenant_by_slug(&f.db, "acme")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(acme.placement, Custom);
    assert_eq!(acme.host.as_deref(), Some("login.acme.test"));
    let (status, _) = common::get(&f.app, &format!("https://login.acme.test{DISCOVERY}")).await;
    assert_eq!(status, StatusCode::OK);
    // Re-runs: the same address or none are fine, another is refused.
    for (placement, host) in [
        (Some(Custom), Some("login.acme.test")),
        (None, None),
        (Some(Custom), None),
    ] {
        let report = bootstrap::run(&f.db, &f.config, &opts(placement, host))
            .await
            .unwrap();
        assert!(!report.tenant_created);
    }
    for (placement, host) in [
        (Some(Custom), Some("other.acme.test")),
        (Some(CustomRealm), Some("login.acme.test")),
    ] {
        let run = bootstrap::run(&f.db, &f.config, &opts(placement, host)).await;
        assert!(run.is_err(), "{placement:?} {host:?}");
    }
}
