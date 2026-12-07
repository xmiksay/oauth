//! Invariants 0.3.0 enforced with Postgres-only schema constructs (partial
//! and NULLS NOT DISTINCT unique indexes, `num_nonnulls` / CASE CHECKs, a
//! trigger, `ON DELETE SET NULL (col)`) that the portable 0.4.0 baseline
//! still enforces in the database: a write around the application is
//! refused. Raw SQL here only plays such a write (on every backend: ids
//! are spelled by [`u`]).

use crate::common::{self, flow::Fixture};
use entity::enums::{KeyStatus, SigningAlg, TenantPlacement};
use oauth_server::{
    db,
    directory::{self, NewTenant},
    keys,
};
use sea_orm::{ConnectionTrait, DatabaseConnection};
use uuid::Uuid;

/// A UUID literal as the backend stores it: text on Postgres, 16 bytes on
/// MySQL (`binary(16)`) and SQLite.
fn u(id: Uuid) -> String {
    if !matches!(common::backend(), common::Backend::Postgres) {
        format!("X'{}'", id.simple())
    } else {
        format!("'{id}'")
    }
}

async fn refused(db: &DatabaseConnection, sql: &str) {
    assert!(db.execute_unprepared(sql).await.is_err(), "accepted: {sql}");
}

async fn accepted(db: &DatabaseConnection, sql: &str) {
    db.execute_unprepared(sql).await.expect(sql);
}

#[tokio::test]
async fn one_system_tenant_and_its_retired_slugs_only() {
    let f = Fixture::new().await;
    let (sys, other) = (u(Uuid::now_v7()), u(Uuid::now_v7()));
    let insert = |id: &str, slug: &str, slot: &str| {
        format!(
            "INSERT INTO tenants (id, slug, display_name, is_system, system_slot) \
             VALUES ({id}, '{slug}', 'T', {}, {slot})",
            slot != "NULL"
        )
    };
    accepted(&f.db, &insert(&sys, "root", "TRUE")).await;
    // A second system tenant, or one whose slot disagrees with is_system.
    refused(&f.db, &insert(&other, "second", "TRUE")).await;
    refused(
        &f.db,
        &format!(
            "INSERT INTO tenants (id, slug, display_name, is_system) VALUES ({other}, 'x2', 'T', true)"
        ),
    )
    .await;
    // Retired slugs belong to the system tenant only (composite FK on its
    // system_slot), and keep it from being deleted.
    accepted(
        &f.db,
        &format!(
            "INSERT INTO retired_tenant_slugs (slug, tenant_id, system_slot) VALUES ('old', {sys}, true)"
        ),
    )
    .await;
    let regular = u(f.tenant.id);
    for sql in [
        format!(
            "INSERT INTO retired_tenant_slugs (slug, tenant_id, system_slot) \
             VALUES ('stolen', {regular}, true)"
        ),
        format!(
            "INSERT INTO retired_tenant_slugs (slug, tenant_id, system_slot) \
             VALUES ('stolen', {sys}, false)"
        ),
        format!("DELETE FROM tenants WHERE id = {sys}"),
        format!("UPDATE tenants SET is_system = false, system_slot = NULL WHERE id = {sys}"),
    ] {
        refused(&f.db, &sql).await;
    }
}

#[tokio::test]
async fn one_apex_tenant_and_one_root_tenant_per_custom_host() {
    let f = Fixture::new().await;
    assert_eq!(f.tenant.placement, TenantPlacement::Subdomain);
    let insert = |slug: &str, cols: &str, vals: &str| {
        format!(
            "INSERT INTO tenants (id, slug, display_name, {cols}) VALUES ({}, '{slug}', 'T', {vals})",
            u(Uuid::now_v7())
        )
    };
    let apex = "placement, apex_slot";
    accepted(&f.db, &insert("a1", apex, "'apex', TRUE")).await;
    refused(&f.db, &insert("a2", apex, "'apex', TRUE")).await;
    let custom = "placement, host, custom_slot";
    let root = "'custom', 'id.acme.test', 'id.acme.test'";
    accepted(&f.db, &insert("c1", custom, root)).await;
    refused(&f.db, &insert("c2", custom, root)).await;
    // Realm tenants share a host with its root tenant and each other.
    let realm = "placement, host";
    for slug in ["r1", "r2"] {
        accepted(
            &f.db,
            &insert(slug, realm, "'custom_realm', 'id.acme.test'"),
        )
        .await;
    }
    // Each column's own domain.
    for (slug, cols, vals) in [
        ("p1", "placement", "'elsewhere'"),
        ("p2", "placement", "NULL"),
        ("p3", realm, "'custom', ''"),
        ("p4", "apex_slot", "FALSE"),
        ("p5", "custom_slot", "''"),
    ] {
        refused(&f.db, &insert(slug, cols, vals)).await;
    }
}

#[tokio::test]
async fn one_active_and_one_next_key_per_tenant_and_alg() {
    let f = Fixture::new().await;
    let insert = |status: KeyStatus| {
        let (db, config, tenant) = (&f.db, &f.config, f.tenant.id);
        async move {
            let key = keys::generate(SigningAlg::Es256).await.unwrap();
            keys::insert(db, &config.master_key, tenant, &key, status).await
        }
    };
    // The fixture tenant has its active ES256 key already.
    assert!(insert(KeyStatus::Active).await.is_err());
    insert(KeyStatus::Next).await.unwrap();
    assert!(insert(KeyStatus::Next).await.is_err());
    // The slot must follow the status.
    refused(
        &f.db,
        "UPDATE signing_keys SET status = 'retired', retired_at = CURRENT_TIMESTAMP, expires_at = CURRENT_TIMESTAMP \
         WHERE status = 'next'",
    )
    .await;
}

#[tokio::test]
async fn grants_assignments_and_permissions_are_unique_per_principal() {
    let f = Fixture::new().await;
    let (t, web, orders, user) = (u(f.tenant.id), u(f.web.id), u(f.orders.id), u(f.user.id));
    let consent = |user: &str, admin: &str| {
        format!(
            "INSERT INTO consent_grants (id, tenant_id, client_application_id, \
             resource_application_id, user_id, scopes, admin_grant) \
             VALUES ({}, {t}, {web}, {orders}, {user}, '[]', {admin})",
            u(Uuid::now_v7())
        )
    };
    let user_sql = user.clone();
    accepted(&f.db, &consent("NULL", "TRUE")).await;
    refused(&f.db, &consent("NULL", "TRUE")).await;
    refused(&f.db, &consent("NULL", "NULL")).await;
    refused(&f.db, &consent(&user_sql, "TRUE")).await;
    accepted(&f.db, &consent(&user_sql, "NULL")).await;
    refused(&f.db, &consent(&user_sql, "NULL")).await;

    let role = format!(
        "(SELECT id FROM app_roles WHERE application_id = {orders} AND value = 'Orders.Approver')"
    );
    let assign = |principal: &str| {
        format!(
            "INSERT INTO app_role_assignments (id, tenant_id, resource_application_id, \
             app_role_id, user_id, group_id, client_application_id) \
             VALUES ({}, {t}, {orders}, {role}, {principal})",
            u(Uuid::now_v7())
        )
    };
    let alone = format!("{user}, NULL, NULL");
    accepted(&f.db, &assign(&alone)).await;
    refused(&f.db, &assign(&alone)).await;
    refused(&f.db, &assign("NULL, NULL, NULL")).await;
    refused(&f.db, &assign(&format!("{user}, {}, NULL", u(f.group)))).await;

    let scope = format!(
        "(SELECT id FROM app_scopes WHERE application_id = {orders} AND value = 'Orders.Read')"
    );
    let require = |scope: &str, role: &str| {
        format!(
            "INSERT INTO app_required_permissions (id, tenant_id, application_id, \
             resource_application_id, scope_id, app_role_id) \
             VALUES ({}, {t}, {}, {orders}, {scope}, {role})",
            u(Uuid::now_v7()),
            u(f.spa.id)
        )
    };
    accepted(&f.db, &require(&scope, "NULL")).await;
    refused(&f.db, &require(&scope, "NULL")).await;
    refused(&f.db, &require("NULL", "NULL")).await;
    refused(&f.db, &require(&scope, &role)).await;
}

#[tokio::test]
async fn keys_lengths_and_provider_links_hold_without_the_application() {
    let f = Fixture::new().await;
    let t = u(f.tenant.id);
    // `groups` is a reserved word on MySQL 8.
    let table = if common::is_mysql() {
        "`groups`"
    } else {
        "\"groups\""
    };
    let group = |name: &str, key: &str| {
        format!(
            "INSERT INTO {table} (id, tenant_id, display_name, display_name_key) \
             VALUES ({}, {t}, '{name}', '{key}')",
            u(Uuid::now_v7())
        )
    };
    accepted(&f.db, &group("Ops", "ops")).await;
    refused(&f.db, &group("OPS", "ops")).await;
    // Lengths stay in the schema (in characters).
    let long = "x".repeat(257);
    refused(&f.db, &group(&long, &long)).await;
    refused(&f.db, &group("", "")).await;
    refused(
        &f.db,
        &format!("UPDATE users SET email = 'ab' WHERE id = {}", u(f.user.id)),
    )
    .await;

    // A provider still named by a membership can't be deleted: deleting or
    // repointing one first drops / unmarks its memberships
    // (`group_map::drop_owned`), which the FK now insists on.
    let idp = u(Uuid::now_v7());
    accepted(
        &f.db,
        &format!(
            "INSERT INTO identity_providers (id, tenant_id, name, issuer, client_id, scopes, \
             email_domains, allowed_tenants) VALUES ({idp}, {t}, 'Up', \
             'https://up.example', 'c', '[]', '[]', '[]'); \
             UPDATE group_members SET idp_id = {idp} WHERE user_id = {}",
            u(f.user.id)
        ),
    )
    .await;
    refused(
        &f.db,
        &format!("DELETE FROM identity_providers WHERE id = {idp}"),
    )
    .await;
    accepted(
        &f.db,
        &format!(
            "UPDATE group_members SET idp_id = NULL WHERE idp_id = {idp}; \
             DELETE FROM identity_providers WHERE id = {idp}"
        ),
    )
    .await;
}

/// The system tenant's slug history stays append-only through the only
/// path that writes it: renaming back and forth keeps each slug's first
/// row, and a regular tenant can't take one.
#[tokio::test]
async fn retired_slugs_accumulate_through_renames() {
    let pg = common::start_db().await;
    let conn = db::connect(&pg.url).await.unwrap();
    let config = |slug: &'static str| {
        common::config_with(
            &pg.url,
            common::PUBLIC_URL,
            &[("SYSTEM_TENANT_SLUG", slug), ("SYSTEM_TENANT_RENAME", "1")],
        )
        .unwrap()
    };
    let opts = oauth_server::bootstrap::Options {
        admin_email: Some("root@example.com".into()),
        ..Default::default()
    };
    oauth_server::bootstrap::run(&conn, &config("root"), &opts)
        .await
        .unwrap();
    let history = || async {
        use sea_orm::{EntityTrait, QueryOrder};
        entity::retired_tenant_slugs::Entity::find()
            .order_by_asc(entity::retired_tenant_slugs::Column::Slug)
            .all(&conn)
            .await
            .unwrap()
            .iter()
            .map(|r| format!("{}@{}", r.slug, r.retired_at))
            .collect::<Vec<_>>()
    };
    db::migrate_and_reconcile(&conn, &config("idp-main"))
        .await
        .unwrap();
    let first = history().await;
    assert_eq!(first.len(), 1);
    db::migrate_and_reconcile(&conn, &config("root"))
        .await
        .unwrap();
    db::migrate_and_reconcile(&conn, &config("idp-main"))
        .await
        .unwrap();
    let after = history().await;
    assert_eq!(after.len(), 2);
    assert!(
        after.contains(&first[0]),
        "the first retirement is kept: {after:?}"
    );
    let err = directory::create_tenant(
        &conn,
        &config("idp-main"),
        NewTenant {
            slug: "root",
            display_name: "Squatter",
        },
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("reserved"), "{err}");
}
