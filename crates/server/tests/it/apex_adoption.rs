//! `APEX_TENANT` is adopted once at startup: the named tenant becomes the
//! stored `apex` tenant, and the variable is ignored from then on (a
//! restart without it keeps the tenant on the apex; one naming another
//! tenant is refused).

use crate::common;

use crate::common::{
    PUBLIC_URL, at,
    flow::{Fixture, T},
};
use entity::{
    audit_events,
    enums::{ActorType, TenantPlacement},
    tenants,
};
use oauth_server::{
    config::Config,
    db,
    directory::{self, NewTenant, builtin_apps},
};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, sea_query::Expr};
use serde_json::json;

fn with_apex(f: &Fixture, slug: &str) -> Config {
    common::config_with(&f.config.database_url, PUBLIC_URL, &[("APEX_TENANT", slug)]).unwrap()
}

async fn set_disabled(f: &Fixture, slug: &str, disabled: bool) {
    tenants::Entity::update_many()
        .col_expr(tenants::Column::Disabled, Expr::value(disabled))
        .filter(tenants::Column::Slug.eq(slug))
        .exec(&f.db)
        .await
        .unwrap();
}

async fn placement(f: &Fixture, slug: &str) -> (TenantPlacement, Option<bool>) {
    let t = directory::find_tenant_by_slug(&f.db, slug)
        .await
        .unwrap()
        .unwrap();
    (t.placement, t.apex_slot)
}

/// `tenant.update` events in the tenant's own log.
async fn updates(f: &Fixture) -> Vec<audit_events::Model> {
    audit_events::Entity::find()
        .filter(audit_events::Column::TenantId.eq(f.tenant.id))
        .filter(audit_events::Column::EventType.eq("tenant.update"))
        .all(&f.db)
        .await
        .unwrap()
}

/// The admin portal's `(redirect_uris, post_logout_redirect_uris)`.
async fn admin_uris(f: &Fixture) -> (Vec<String>, Vec<String>) {
    let app = common::mgmt::app_by_client_id(&f.db, f.tenant.id, builtin_apps::ADMIN_PORTAL).await;
    (
        app.redirect_uris.into_vec(),
        app.post_logout_redirect_uris.into_vec(),
    )
}

#[tokio::test]
async fn startup_refuses_a_missing_or_disabled_apex_tenant() {
    let f = Fixture::new().await;
    let err = db::migrate_and_reconcile(&f.db, &with_apex(&f, "nope"))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("no such tenant"), "{err:#}");
    set_disabled(&f, T, true).await;
    let err = db::migrate_and_reconcile(&f.db, &with_apex(&f, T))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("disabled"), "{err:#}");
    // Nothing was adopted on the way.
    assert_eq!(placement(&f, T).await, (TenantPlacement::Subdomain, None));
}

#[tokio::test]
async fn adopted_once_then_stored() {
    let f = Fixture::new().await;
    let other = NewTenant {
        slug: "fabrikam",
        display_name: "Fabrikam",
    };
    directory::create_tenant(&f.db, &f.config, other)
        .await
        .unwrap();
    assert_eq!(
        admin_uris(&f).await,
        (vec![at(T, "/admin/callback")], vec![at(T, "/admin")])
    );

    // Adopted, and the built-in SPAs move to the apex.
    db::migrate_and_reconcile(&f.db, &with_apex(&f, T))
        .await
        .unwrap();
    assert_eq!(placement(&f, T).await, (TenantPlacement::Apex, Some(true)));
    let apex = |path: &str| format!("{PUBLIC_URL}{path}");
    assert_eq!(
        admin_uris(&f).await,
        (vec![apex("/admin/callback")], vec![apex("/admin")])
    );
    let my = common::mgmt::app_by_client_id(&f.db, f.tenant.id, builtin_apps::MY_ACCOUNT).await;
    assert_eq!(my.redirect_uris, [apex("/myaccount/callback")]);
    // Audited once, by the system, in the tenant's own log.
    let [event] = updates(&f).await.try_into().unwrap();
    assert_eq!(event.actor_type, ActorType::System);
    assert_eq!(event.actor_id, None);
    assert_eq!(event.target_id, Some(f.tenant.id));
    assert_eq!(
        event.details,
        json!({ "slug": T, "fields": ["placement"], "placement": "apex", "via": "startup" })
    );

    // Restarting with the same value is a no-op, and without it the tenant
    // stays on the apex: the placement is stored, not configured.
    db::migrate_and_reconcile(&f.db, &with_apex(&f, T))
        .await
        .unwrap();
    db::migrate_and_reconcile(&f.db, &f.config).await.unwrap();
    assert_eq!(placement(&f, T).await, (TenantPlacement::Apex, Some(true)));
    assert_eq!(
        admin_uris(&f).await,
        (vec![apex("/admin/callback")], vec![apex("/admin")])
    );
    assert_eq!(updates(&f).await.len(), 1, "a restart audits nothing");

    // Naming another tenant now is refused, and changes nothing.
    let err = db::migrate_and_reconcile(&f.db, &with_apex(&f, "fabrikam"))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("is the apex tenant"), "{err:#}");
    assert_eq!(placement(&f, T).await, (TenantPlacement::Apex, Some(true)));
    assert_eq!(
        placement(&f, "fabrikam").await,
        (TenantPlacement::Subdomain, None)
    );
}

#[tokio::test]
async fn a_disabled_stored_apex_tenant_still_holds_the_apex() {
    let f = Fixture::with_env(&[("APEX_TENANT", T)], false).await;
    set_disabled(&f, T, true).await;
    // Unset or unchanged, startup accepts it (the tenant is simply not
    // served, see `apex_tenant`); another tenant can't take its place.
    db::migrate_and_reconcile(&f.db, &f.config).await.unwrap();
    db::migrate_and_reconcile(
        &f.db,
        &common::config_with(&f.config.database_url, PUBLIC_URL, &[]).unwrap(),
    )
    .await
    .unwrap();
    let fabrikam = NewTenant {
        slug: "fabrikam",
        display_name: "Fabrikam",
    };
    directory::create_tenant(&f.db, &f.config, fabrikam)
        .await
        .unwrap();
    let err = db::migrate_and_reconcile(&f.db, &with_apex(&f, "fabrikam"))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("is the apex tenant"), "{err:#}");
}
