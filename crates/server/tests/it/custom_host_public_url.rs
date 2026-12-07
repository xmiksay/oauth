//! A custom host stored before `PUBLIC_URL` changed so that it is now the
//! apex or under it: requests for it reach another tenant while the custom
//! tenant still derives its issuer from it. Startup refuses such a tenant
//! enabled, and it can't be re-enabled.

use axum::http::{Method, StatusCode};
use entity::tenants;
use oauth_server::{db, directory};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, IntoActiveModel};
use serde_json::json;

use crate::common::{at, flow::Fixture, mgmt::call, tenant_users::setup_on};

/// Rewrites the stored host, as if the tenant had been created on it under
/// an older `PUBLIC_URL` (the API refuses it under today's).
async fn move_host(f: &Fixture, slug: &str, host: &str) {
    let t = directory::find_tenant_by_slug(&f.db, slug)
        .await
        .unwrap()
        .unwrap();
    let slot = t.custom_slot.is_some().then(|| host.to_owned());
    let mut row: tenants::ActiveModel = t.into_active_model();
    row.host = Set(Some(host.into()));
    row.custom_slot = Set(slot);
    row.update(&f.db).await.unwrap();
}

async fn patch(f: &Fixture, token: &str, slug: &str, disabled: bool) -> StatusCode {
    let path = at("system", &format!("/api/v1/tenants/{slug}"));
    let body = json!({ "disabled": disabled });
    let (status, out) = call(&f.app, Method::PATCH, &path, Some(token), Some(&body)).await;
    assert!(status != StatusCode::INTERNAL_SERVER_ERROR, "{out}");
    status
}

#[tokio::test]
async fn a_custom_host_now_under_public_url_is_refused() {
    let (f, _system, _root, token) = setup_on(Fixture::new().await).await;
    let tenants = [
        ("acme", "custom", "login.id.example.test"),
        ("globex", "custom_realm", "id.example.test"),
    ];
    for (slug, placement, _) in tenants {
        let body = json!({
            "slug": slug,
            "display_name": slug,
            "admin_email": "a@b.c",
            "placement": placement,
            "host": "login.acme.test",
        });
        let path = at("system", "/api/v1/tenants");
        let (status, out) = call(&f.app, Method::POST, &path, Some(&token), Some(&body)).await;
        assert_eq!(status, StatusCode::CREATED, "{out}");
    }
    db::migrate_and_reconcile(&f.db, &f.config).await.unwrap();
    for (slug, _, host) in tenants {
        move_host(&f, slug, host).await;
    }

    let err = format!(
        "{:#}",
        db::migrate_and_reconcile(&f.db, &f.config)
            .await
            .unwrap_err()
    );
    for (slug, _, host) in tenants {
        assert!(err.contains(&format!("{slug} ({host})")), "{err}");
    }

    // Disabled, they no longer stop startup and can't come back.
    for (slug, _, _) in tenants {
        assert_eq!(patch(&f, &token, slug, true).await, StatusCode::OK);
    }
    db::migrate_and_reconcile(&f.db, &f.config).await.unwrap();
    for (slug, _, _) in tenants {
        assert_eq!(
            patch(&f, &token, slug, false).await,
            StatusCode::BAD_REQUEST
        );
        let t = directory::find_tenant_by_slug(&f.db, slug)
            .await
            .unwrap()
            .unwrap();
        assert!(t.disabled, "{slug}");
    }
}
