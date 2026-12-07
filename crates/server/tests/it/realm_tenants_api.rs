//! Creating realm tenants: `placement` on `POST /api/v1/tenants` (fixed
//! afterwards) and bootstrap's `--tenant-placement`.

use axum::http::{Method, StatusCode};
use entity::{audit_events, enums::TenantPlacement};
use oauth_server::{
    bootstrap::{self, TenantOptions},
    directory,
};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::{Value, json};

use crate::common::{
    self, PUBLIC_URL, at, flow::Fixture, mgmt::call, realm::realm, tenant_users::setup_on,
};

async fn create(
    f: &Fixture,
    token: &str,
    slug: &str,
    placement: Option<&str>,
) -> (StatusCode, Value) {
    let mut body = json!({ "slug": slug, "display_name": slug, "admin_email": "a@b.c" });
    if let Some(p) = placement {
        body["placement"] = json!(p);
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

#[tokio::test]
async fn the_tenants_api_creates_realm_tenants() {
    let (f, _system, _root, token) = setup_on(Fixture::new().await).await;
    let (status, out) = create(&f, &token, "acme", Some("apex_realm")).await;
    assert_eq!(status, StatusCode::CREATED, "{out}");
    assert_eq!(out["tenant"]["placement"], "apex_realm");
    assert_eq!(out["tenant"]["base_url"], realm("acme", ""));
    // `origin` stays the browser origin: the apex's.
    assert_eq!(out["tenant"]["origin"], PUBLIC_URL);
    let (status, doc) =
        common::get(&f.app, &realm("acme", "/.well-known/openid-configuration")).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        common::get(&f.app, &at("acme", "/.well-known/openid-configuration"))
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // Default: the subdomain.
    let (status, out) = create(&f, &token, "globex", None).await;
    assert_eq!(status, StatusCode::CREATED, "{out}");
    assert_eq!(out["tenant"]["placement"], "subdomain");
    assert_eq!(out["tenant"]["base_url"], at("globex", ""));
    assert_eq!(out["tenant"]["origin"], at("globex", ""));

    // `apex` only comes from APEX_TENANT; custom placements need a host.
    for (slug, placement) in [
        ("p1", "apex"),
        ("p2", "custom"),
        ("p3", "custom_realm"),
        ("p4", "realm"),
    ] {
        let (status, out) = create(&f, &token, slug, Some(placement)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{placement}: {out}");
        assert!(
            directory::find_tenant_by_slug(&f.db, slug)
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn a_placement_cannot_be_changed() {
    let (f, _system, _root, token) = setup_on(Fixture::new().await).await;
    let (status, _) = create(&f, &token, "acme", Some("apex_realm")).await;
    assert_eq!(status, StatusCode::CREATED);
    let path = at("system", "/api/v1/tenants/acme");
    for body in [
        json!({ "placement": "subdomain" }),
        json!({ "base_url": "x" }),
    ] {
        let (status, out) = call(&f.app, Method::PATCH, &path, Some(&token), Some(&body)).await;
        assert!(status.is_client_error(), "{status} {out}");
    }
    let (status, out) = call(&f.app, Method::GET, &path, Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(out["placement"], "apex_realm");
    assert_eq!(out["base_url"], realm("acme", ""));
}

fn opts(placement: Option<TenantPlacement>) -> bootstrap::Options {
    bootstrap::Options {
        admin_email: Some("boss@example.com".into()),
        tenant: Some(TenantOptions {
            slug: "acme".into(),
            display_name: None,
            placement,
            host: None,
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn bootstrap_creates_a_realm_tenant() {
    let f = Fixture::new().await;
    let report = bootstrap::run(&f.db, &f.config, &opts(Some(TenantPlacement::ApexRealm)))
        .await
        .unwrap();
    assert!(report.tenant_created);
    let acme = directory::find_tenant_by_slug(&f.db, "acme")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(acme.placement, TenantPlacement::ApexRealm);
    let created = audit_events::Entity::find()
        .filter(audit_events::Column::TenantId.eq(acme.id))
        .filter(audit_events::Column::EventType.eq("tenant.create"))
        .one(&f.db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        created.details,
        json!({ "slug": "acme", "placement": "apex_realm", "host": null })
    );
    let (status, _) =
        common::get(&f.app, &realm("acme", "/.well-known/openid-configuration")).await;
    assert_eq!(status, StatusCode::OK);
    // Re-runs: the same placement or none are fine, another is refused.
    for placement in [Some(TenantPlacement::ApexRealm), None] {
        let report = bootstrap::run(&f.db, &f.config, &opts(placement))
            .await
            .unwrap();
        assert!(!report.tenant_created);
    }
    let err = bootstrap::run(&f.db, &f.config, &opts(Some(TenantPlacement::Subdomain)))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("can't be changed"), "{err:#}");
    // Neither path makes an apex tenant.
    let err = bootstrap::run(&f.db, &f.config, &{
        let mut o = opts(Some(TenantPlacement::Apex));
        o.tenant.as_mut().unwrap().slug = "northwind".into();
        o
    })
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("placement"), "{err:#}");
}
