//! The 0.3.0 → 0.4.0 upgrade: `docs/upgrade/0.4.0-postgres.sql` turns a
//! 0.3.0 database (`fixtures/schema-0.3.0.sql`: v0.3.0's schema, its 27
//! `seaql_migrations` rows and representative data) into exactly the
//! schema the baseline migration creates, keeping the data (the migrations
//! after the baseline then run normally); an unconverted
//! database is refused at startup. Raw SQL here only loads the fixture /
//! script and reads the catalogs.

use crate::common;

use std::collections::BTreeSet;

use entity::{
    application_origins, applications, consent_grants, device_authorizations, groups,
    identity_providers, sessions, signing_keys, tenants, users, webauthn_credentials,
};
use migration::{BASELINE, Migrator, MigratorTrait};
use oauth_server::{cors, db};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder,
    Statement,
};
use uuid::Uuid;

const FIXTURE: &str = include_str!("fixtures/schema-0.3.0.sql");
const CONVERT: &str = include_str!("../../../../docs/upgrade/0.4.0-postgres.sql");

/// Runs a whole SQL file on a connection of its own (the fixture empties
/// `search_path` for its session).
async fn run_file(url: &str, sql: &str) -> Result<(), sea_orm::DbErr> {
    let conn = db::connect(url).await.unwrap();
    let result = conn.execute_unprepared(sql).await.map(|_| ());
    conn.close().await.unwrap();
    result
}

async fn rows(conn: &DatabaseConnection, sql: &str) -> BTreeSet<String> {
    conn.query_all_raw(Statement::from_string(conn.get_database_backend(), sql))
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get::<String>("", "line").unwrap())
        .collect()
}

/// Every table's columns (type, length, nullability, default), every
/// constraint with its definition and every index with its definition.
/// NOT NULL constraints (catalogued since Postgres 18) are left to the
/// columns' nullability, so the comparison means the same on 17 and 18.
async fn catalog(conn: &DatabaseConnection) -> [BTreeSet<String>; 3] {
    let columns = rows(
        conn,
        "SELECT concat_ws(' | ', table_name, column_name, data_type, udt_name, \
           character_maximum_length, is_nullable, column_default) AS line \
         FROM information_schema.columns WHERE table_schema = 'public'",
    )
    .await;
    let constraints = rows(
        conn,
        "SELECT concat_ws(' | ', conrelid::regclass::text, conname, contype, \
           pg_get_constraintdef(oid)) AS line \
         FROM pg_constraint WHERE connamespace = 'public'::regnamespace AND contype <> 'n'",
    )
    .await;
    let indexes = rows(
        conn,
        "SELECT concat_ws(' | ', tablename, indexname, indexdef) AS line \
         FROM pg_indexes WHERE schemaname = 'public'",
    )
    .await;
    [columns, constraints, indexes]
}

async fn versions(conn: &DatabaseConnection) -> Vec<String> {
    rows(conn, "SELECT version AS line FROM seaql_migrations")
        .await
        .into_iter()
        .collect()
}

/// Tables, functions and triggers besides those `catalog` lists.
async fn objects(conn: &DatabaseConnection) -> BTreeSet<String> {
    rows(
        conn,
        "SELECT 'table ' || tablename AS line FROM pg_tables WHERE schemaname = 'public' \
         UNION ALL SELECT 'function ' || proname FROM pg_proc \
           WHERE pronamespace = 'public'::regnamespace \
         UNION ALL SELECT 'trigger ' || tgname FROM pg_trigger t \
           JOIN pg_class c ON c.oid = t.tgrelid \
           WHERE c.relnamespace = 'public'::regnamespace AND NOT t.tgisinternal",
    )
    .await
}

fn id(n: u16) -> Uuid {
    format!("01900000-0000-7000-8000-{n:012x}").parse().unwrap()
}

#[tokio::test]
async fn the_conversion_script_yields_the_baseline_schema_and_keeps_the_data() {
    crate::common::require_backend!(
        Postgres,
        "the 0.3.0 -> 0.4.0 conversion is Postgres-only (fixture, script and catalogs): 0.3.0 ran on Postgres alone"
    );
    let old = common::start_db().await;
    run_file(&old.url, FIXTURE).await.unwrap();
    run_file(&old.url, CONVERT).await.unwrap();
    let converted = db::connect(&old.url).await.unwrap();
    // The baseline is recorded as applied: migrating applies only the
    // migrations after it (and fills the CORS origin index).
    assert_eq!(versions(&converted).await, [BASELINE]);
    db::migrate(&converted).await.unwrap();
    db::ensure_migrated(&converted).await.unwrap();
    assert!(
        Migrator::get_pending_migrations(&converted)
            .await
            .unwrap()
            .is_empty()
    );
    let all: Vec<String> = Migrator::migrations()
        .iter()
        .map(|m| m.name().to_owned())
        .collect();
    assert_eq!(versions(&converted).await, all);

    let fresh = common::start_db().await;
    let baseline = db::connect(&fresh.url).await.unwrap();
    db::migrate(&baseline).await.unwrap();
    let [cols, cons, idx] = catalog(&converted).await;
    let [base_cols, base_cons, base_idx] = catalog(&baseline).await;
    assert_eq!(cols, base_cols, "columns");
    assert_eq!(cons, base_cons, "constraints");
    assert_eq!(idx, base_idx, "indexes");
    assert_eq!(objects(&converted).await, objects(&baseline).await);

    // A second run refuses, and changes nothing.
    let err = run_file(&old.url, CONVERT).await.unwrap_err();
    assert!(err.to_string().contains("already converted"), "{err}");
    let err = run_file(&fresh.url, CONVERT).await.unwrap_err();
    assert!(err.to_string().contains("already converted"), "{err}");

    assert_data(&converted).await;
}

/// The fixture's rows, read through the 0.4.0 entities.
async fn assert_data(conn: &DatabaseConnection) {
    let web = applications::Entity::find_by_id(id(0x401))
        .one(conn)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        web.redirect_uris,
        [
            "https://web.example/cb",
            "https://web.example/Second/cb",
            "http://127.0.0.1/cb"
        ]
    );
    assert_eq!(web.post_logout_redirect_uris, ["https://web.example/bye"]);
    assert_eq!(
        web.web_origins,
        ["https://web.example", "https://other.example:8443"]
    );
    let api = applications::Entity::find_by_id(id(0x402))
        .one(conn)
        .await
        .unwrap()
        .unwrap();
    assert!(api.redirect_uris.is_empty() && api.web_origins.is_empty());
    // The origin index was backfilled from the converted apps.
    for app in [&web, &api] {
        let indexed: BTreeSet<String> = application_origins::Entity::find()
            .filter(application_origins::Column::ApplicationId.eq(app.id))
            .all(conn)
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.origin)
            .collect();
        let derived: BTreeSet<String> = cors::effective_origins(app).into_iter().collect();
        assert_eq!(indexed, derived, "{}", app.client_id);
    }
    assert!(
        cors::tenant_allows(conn, web.tenant_id, "https://other.example:8443")
            .await
            .unwrap()
    );

    let idps = identity_providers::Entity::find()
        .order_by_asc(identity_providers::Column::Id)
        .all(conn)
        .await
        .unwrap();
    assert_eq!(
        idps[0].scopes,
        ["openid", "email", "profile", "offline_access"]
    );
    assert_eq!(
        idps[0].email_domains,
        ["fabrikam.example", "Contoso.Example"]
    );
    assert_eq!(idps[0].allowed_tenants.len(), 2);
    // The old column default, materialized.
    assert_eq!(idps[1].scopes, ["openid", "email", "profile"]);
    assert!(idps[1].email_domains.is_empty() && idps[1].allowed_tenants.is_empty());

    let session = sessions::Entity::find_by_id(id(0x601))
        .one(conn)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.amr, ["pwd", "otp", "mfa"]);
    let passkey = webauthn_credentials::Entity::find_by_id(id(0x801))
        .one(conn)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(passkey.transports, ["usb", "nfc", "hybrid"]);

    let grants = consent_grants::Entity::find()
        .order_by_asc(consent_grants::Column::Id)
        .all(conn)
        .await
        .unwrap();
    assert_eq!(
        (grants[0].user_id, grants[0].admin_grant),
        (None, Some(true))
    );
    assert_eq!(grants[0].scopes, ["Orders.Read", "offline_access"]);
    assert_eq!(grants[1].admin_grant, None);
    assert_eq!(grants[1].scopes, ["openid", "Orders.Write", "Orders.Read"]);

    // The approving session survives as a plain column.
    let devices = device_authorizations::Entity::find()
        .order_by_asc(device_authorizations::Column::Id)
        .all(conn)
        .await
        .unwrap();
    assert_eq!(devices[0].approved_session_id, Some(id(0x601)));
    assert_eq!(devices[0].amr, ["pwd", "otp", "mfa"]);
    assert!(devices[1].amr.is_empty());

    let keys = signing_keys::Entity::find()
        .order_by_asc(signing_keys::Column::Id)
        .all(conn)
        .await
        .unwrap();
    let slots: Vec<_> = keys.iter().map(|k| (k.status, k.slot)).collect();
    assert!(
        slots.iter().all(|(status, slot)| status.slot() == *slot),
        "{slots:?}"
    );

    let tenants = tenants::Entity::find()
        .order_by_asc(tenants::Column::Id)
        .all(conn)
        .await
        .unwrap();
    let systems: Vec<_> = tenants
        .iter()
        .map(|t| (t.is_system, t.system_slot))
        .collect();
    assert_eq!(systems, [(true, Some(true)), (false, None)]);

    // The keys are what the server computes, so lookups find every row.
    for user in users::Entity::find().all(conn).await.unwrap() {
        assert_eq!(user.email_key, entity::fold::key(&user.email));
    }
    for group in groups::Entity::find().all(conn).await.unwrap() {
        assert_eq!(
            group.display_name_key,
            entity::fold::key(&group.display_name)
        );
    }
    let ann = oauth_server::directory::find_user_by_email(conn, id(2), "ann.smith@EXAMPLE.com")
        .await
        .unwrap();
    assert_eq!(ann.map(|u| u.id), Some(id(0x101)));
    let accounting = groups::Entity::find_by_id(id(0x302))
        .one(conn)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accounting.display_name_key, "účetní oddělení");
}

#[tokio::test]
async fn an_unconverted_0_3_0_database_is_refused_at_startup() {
    crate::common::require_backend!(
        Postgres,
        "loads the Postgres 0.3.0 fixture; a MySQL or SQLite deployment always starts at 0.4.0"
    );
    let old = common::start_db().await;
    run_file(&old.url, FIXTURE).await.unwrap();
    let conn = db::connect(&old.url).await.unwrap();
    for err in [
        db::migrate(&conn).await.unwrap_err(),
        db::ensure_migrated(&conn).await.unwrap_err(),
    ] {
        let msg = format!("{err:#}");
        assert!(
            msg.contains("docs/upgrade/0.4.0-postgres.sql") && msg.contains("docs/deploy.md"),
            "{msg}"
        );
    }
    // Nothing was touched.
    assert_eq!(versions(&conn).await.len(), 27);
}

#[tokio::test]
async fn the_conversion_script_refuses_a_database_that_is_not_0_3_0() {
    crate::common::require_backend!(
        Postgres,
        "the conversion script is Postgres-only (0.3.0 ran on Postgres alone)"
    );
    let pg = common::start_db().await;
    run_file(&pg.url, FIXTURE).await.unwrap();
    let conn = db::connect(&pg.url).await.unwrap();
    conn.execute_unprepared(
        "DELETE FROM seaql_migrations WHERE version = 'm20261204_000027_group_nesting'",
    )
    .await
    .unwrap();
    let err = run_file(&pg.url, CONVERT).await.unwrap_err();
    assert!(
        err.to_string().contains("not an oauth 0.3.0 database"),
        "{err}"
    );
    // Rolled back as a whole: still the 0.3.0 schema.
    assert_eq!(versions(&conn).await.len(), 26);
    assert!(
        objects(&conn)
            .await
            .contains("trigger retired_tenant_slugs_guard")
    );
}
