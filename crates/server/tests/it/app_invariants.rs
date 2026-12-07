//! Rules the 0.3.0 schema enforced with Postgres-only CHECKs (regexes,
//! array sizes and contents, byte lengths) and the application owns since
//! the portable 0.4.0 baseline: every write path that can set the value
//! refuses a violation — management API create and PATCH, `oauth apply`,
//! bootstrap, the tenants API. (`identifier_uri`'s `api://` rule:
//! `oidc_security`; normalized keys: `normalized_keys`.) Likewise the ties
//! between `tenants.placement`, `host` and the slot columns, which no
//! portable multi-column CHECK can hold.

use crate::common::{
    self, PUBLIC_URL, at,
    federation::{Fed, IDPS},
    flow::{Fixture, T},
    groups::{group, map},
    mgmt::{app_admin_token, call, mint_user_token, post},
};
use axum::http::{Method, StatusCode};
use entity::{enums::TenantPlacement, tenants};
use oauth_server::{
    bootstrap, db, directory,
    provision::{self, Options},
};
use sea_orm::EntityTrait;
use serde_json::{Value, json};

const APPS: &str = "/api/v1/applications";

async fn apply(f: &Fixture, yaml: &str) -> String {
    let spec = provision::parse(yaml).unwrap();
    let err = provision::run(
        &f.db,
        &f.config,
        &spec,
        &Options { dry_run: false },
        &|_| None,
    )
    .await
    .unwrap_err();
    format!("{err:#}")
}

/// `tenant: contoso` with one application declared by `app` (YAML lines
/// under `  - client_id: x1`).
fn app_yaml(app: &str) -> String {
    format!("tenant: contoso\napplications:\n  - client_id: x1\n    display_name: X\n{app}")
}

async fn patch(f: &Fixture, token: &str, path: &str, body: Value) -> (StatusCode, Value) {
    call(&f.app, Method::PATCH, path, Some(token), Some(&body)).await
}

fn origins(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("https://o{i}.example")).collect()
}

#[tokio::test]
async fn web_origins_are_capped_on_every_path() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let body = json!({ "client_id": "x1", "display_name": "X", "web_origins": origins(33) });
    let (status, out) = post(&f, &token, APPS, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{out}");
    let body = json!({ "client_id": "x1", "display_name": "X", "web_origins": origins(32) });
    let (status, app) = post(&f, &token, APPS, body).await;
    assert_eq!(status, StatusCode::CREATED, "{app}");
    let path = format!("{APPS}/{}", app["id"].as_str().unwrap());
    let (status, out) = patch(&f, &token, &path, json!({ "web_origins": origins(33) })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{out}");
    let list = origins(33).join(", ");
    let err = apply(&f, &app_yaml(&format!("    web_origins: [{list}]\n"))).await;
    assert!(
        err.contains("web_origins") || err.contains("origins"),
        "{err}"
    );
}

#[tokio::test]
async fn scope_and_role_values_are_scope_tokens_on_every_path() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let base = format!("{APPS}/{}", f.orders.id);
    for value in ["has space", "quo\"te", "back\\slash", "", &"x".repeat(121)] {
        let (status, out) = post(
            &f,
            &token,
            &format!("{base}/scopes"),
            json!({ "value": value }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "scope {value:?}: {out}");
        let role = json!({ "value": value, "display_name": "R", "allowed_member_types": ["user"] });
        let (status, out) = post(&f, &token, &format!("{base}/roles"), role).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "role {value:?}: {out}");
    }
    let err = apply(
        &f,
        &app_yaml("    scopes:\n      - { value: \"has space\" }\n"),
    )
    .await;
    assert!(err.contains("scope"), "{err}");
    let role = "    roles:\n      - { value: \"has space\", display_name: R, allowed_member_types: [user] }\n";
    let err = apply(&f, &app_yaml(role)).await;
    assert!(err.contains("role"), "{err}");
}

#[tokio::test]
async fn role_member_types_are_a_non_empty_subset_on_every_path() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let roles = format!("{APPS}/{}/roles", f.orders.id);
    for types in [json!([]), json!(["robot"]), json!(["user", "group"])] {
        let body = json!({ "value": "R.X", "display_name": "R", "allowed_member_types": types });
        let (status, out) = post(&f, &token, &roles, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{types}: {out}");
    }
    let body = json!({ "value": "R.X", "display_name": "R", "allowed_member_types": ["user"] });
    let (status, role) = post(&f, &token, &roles, body).await;
    assert_eq!(status, StatusCode::CREATED, "{role}");
    let path = format!("{roles}/{}", role["id"].as_str().unwrap());
    for types in [json!([]), json!(["robot"])] {
        let (status, out) =
            patch(&f, &token, &path, json!({ "allowed_member_types": types })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{types}: {out}");
    }
    for types in ["[]", "[robot]"] {
        let yaml = format!(
            "    roles:\n      - {{ value: R.Y, display_name: R, allowed_member_types: {types} }}\n"
        );
        let err = apply(&f, &app_yaml(&yaml)).await;
        assert!(
            err.contains("allowed_member_types") || err.contains("member"),
            "{types}: {err}"
        );
    }
}

const TID: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

#[tokio::test]
async fn allowed_tenants_are_entra_only_and_capped_on_every_path() {
    let fed = Fed::new().await;
    let (status, out) = fed
        .api(
            Method::POST,
            IDPS,
            Some(fed.body(json!({ "allowed_tenants": [TID] }))),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "oidc: {out}");
    let many: Vec<String> = (0..51)
        .map(|n| format!("00000000-0000-0000-0000-{n:012x}"))
        .collect();
    let entra = json!({
        "kind": "entra",
        "name": "Entra",
        "issuer": "https://login.microsoftonline.com/{tenantid}/v2.0",
        "client_id": "entra-client",
        "allowed_tenants": many,
    });
    let (status, out) = fed.api(Method::POST, IDPS, Some(entra)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "51 tenants: {out}");
    let idp = fed.idp(json!({})).await;
    let (status, out) = fed
        .api(
            Method::PATCH,
            &format!("{IDPS}/{idp}"),
            Some(json!({ "allowed_tenants": [TID] })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "PATCH oidc: {out}");
    let yaml = format!(
        "tenant: contoso\nidentity_providers:\n  - name: Corp\n    issuer: https://login.corp.example\n    \
         client_id: corp\n    allowed_tenants: [{TID}]\n"
    );
    let err = apply(&fed.f, &yaml).await;
    assert!(err.contains("allowed_tenants"), "{err}");
}

#[tokio::test]
async fn group_mapping_claims_and_values_are_checked() {
    let fed = Fed::new().await;
    let idp = fed.idp(json!({})).await;
    let eng = group(&fed, "Eng").await;
    for claim in ["bad claim", "x\"y", &"c".repeat(65)] {
        let (status, out) = map(&fed, &idp, claim, "v", eng).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{claim:?}: {out}");
    }
    // 256 bytes at most (the old CHECK counted bytes, not characters).
    let (status, out) = map(&fed, &idp, "groups", &"ž".repeat(129), eng).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "258 bytes: {out}");
    let (status, out) = map(&fed, &idp, "groups", &"ž".repeat(128), eng).await;
    assert_eq!(status, StatusCode::CREATED, "256 bytes: {out}");
}

#[tokio::test]
async fn tenant_slugs_are_dns_labels_on_every_path() {
    let f = Fixture::new().await;
    let (_, token) = system_admin(&f).await;
    let bad = [
        "Upper",
        "under_score",
        "-lead",
        "a",
        "xn--abc",
        &"a".repeat(64),
    ];
    for slug in bad {
        let body = json!({ "slug": slug, "display_name": "T", "admin_email": "a@b.c" });
        let (status, out) = call(
            &f.app,
            Method::POST,
            &at("system", "/api/v1/tenants"),
            Some(&token),
            Some(&body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{slug:?}: {out}");
        let opts = bootstrap::Options {
            admin_email: Some("boss@example.com".into()),
            tenant: Some(bootstrap::TenantOptions {
                slug: slug.to_owned(),
                display_name: None,
                placement: None,
                host: None,
            }),
            ..Default::default()
        };
        assert!(
            bootstrap::run(&f.db, &f.config, &opts).await.is_err(),
            "{slug:?}"
        );
        assert!(
            directory::find_tenant_by_slug(&f.db, slug)
                .await
                .unwrap()
                .is_none()
        );
    }
}

/// The system admin `root@example.com` (bootstrapped) and a token of theirs.
async fn system_admin(f: &Fixture) -> (tenants::Model, String) {
    let opts = bootstrap::Options {
        admin_email: Some("root@example.com".into()),
        ..Default::default()
    };
    bootstrap::run(&f.db, &f.config, &opts).await.unwrap();
    let system = directory::find_system_tenant(&f.db).await.unwrap().unwrap();
    let root = directory::find_user_by_email(&f.db, system.id, "root@example.com")
        .await
        .unwrap()
        .unwrap();
    let token = mint_user_token(&f.db, &f.config, &system, &root).await;
    (system, token)
}

async fn placement_of(f: &Fixture, slug: &str) -> TenantPlacement {
    let t = directory::find_tenant_by_slug(&f.db, slug)
        .await
        .unwrap()
        .unwrap();
    assert_slots_follow_placement(&t);
    t.placement
}

fn assert_slots_follow_placement(t: &tenants::Model) {
    let p = t.placement;
    assert_eq!(t.apex_slot, p.apex_slot(), "{}", t.slug);
    assert_eq!(
        t.custom_slot,
        p.custom_slot(t.host.as_deref()),
        "{}",
        t.slug
    );
    assert_eq!(t.host.is_some(), p.has_custom_host(), "{}", t.slug);
}

#[tokio::test]
async fn placement_slots_and_host_agree_on_every_path() {
    use TenantPlacement::{Apex, ApexRealm, Custom, CustomRealm, Subdomain};
    let f = Fixture::new().await;
    // `directory::create_tenant` (the fixture's tenant).
    assert_eq!(placement_of(&f, T).await, Subdomain);
    // Bootstrap: the system tenant, then a regular one (`TENANT=`).
    let (system, token) = system_admin(&f).await;
    assert_eq!(placement_of(&f, &system.slug).await, Subdomain);
    let opts = bootstrap::Options {
        admin_email: Some("boss@example.com".into()),
        tenant: Some(bootstrap::TenantOptions {
            slug: "fabrikam".into(),
            display_name: None,
            placement: None,
            host: None,
        }),
        ..Default::default()
    };
    bootstrap::run(&f.db, &f.config, &opts).await.unwrap();
    assert_eq!(placement_of(&f, "fabrikam").await, Subdomain);
    let opts = bootstrap::Options {
        admin_email: Some("boss@example.com".into()),
        tenant: Some(bootstrap::TenantOptions {
            slug: "tailspin".into(),
            display_name: None,
            placement: Some(ApexRealm),
            host: None,
        }),
        ..Default::default()
    };
    bootstrap::run(&f.db, &f.config, &opts).await.unwrap();
    assert_eq!(placement_of(&f, "tailspin").await, ApexRealm);
    let opts = bootstrap::Options {
        admin_email: Some("boss@example.com".into()),
        tenant: Some(bootstrap::TenantOptions {
            slug: "woodgrove".into(),
            display_name: None,
            placement: Some(CustomRealm),
            host: Some("login.woodgrove.test".into()),
        }),
        ..Default::default()
    };
    bootstrap::run(&f.db, &f.config, &opts).await.unwrap();
    assert_eq!(placement_of(&f, "woodgrove").await, CustomRealm);
    // The tenants API, with each placement it creates.
    for (slug, placement, host, expected) in [
        ("northwind", None, None, Subdomain),
        ("adatum", Some("apex_realm"), None, ApexRealm),
        ("litware", Some("custom"), Some("id.litware.test"), Custom),
        (
            "proseware",
            Some("custom_realm"),
            Some("id.litware.test"),
            CustomRealm,
        ),
    ] {
        let mut body = json!({ "slug": slug, "display_name": "N", "admin_email": "a@b.c" });
        if let Some(p) = placement {
            body["placement"] = json!(p);
        }
        if let Some(h) = host {
            body["host"] = json!(h);
        }
        let (status, out) = call(
            &f.app,
            Method::POST,
            &at(&system.slug, "/api/v1/tenants"),
            Some(&token),
            Some(&body),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{out}");
        assert_eq!(placement_of(&f, slug).await, expected);
    }
    // The `APEX_TENANT` adoption, the one path that changes a placement.
    let config = common::config_with(
        &f.config.database_url,
        PUBLIC_URL,
        &[("APEX_TENANT", "fabrikam")],
    )
    .unwrap();
    db::migrate_and_reconcile(&f.db, &config).await.unwrap();
    assert_eq!(placement_of(&f, "fabrikam").await, Apex);
    for t in tenants::Entity::find().all(&f.db).await.unwrap() {
        assert_slots_follow_placement(&t);
    }
}
