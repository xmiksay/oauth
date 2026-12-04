//! What only MySQL needs checked: the server requirements `db::connect`
//! enforces, unique keys recognised by name in MySQL's message, foreign
//! keys, `insert_absent` without `ON CONFLICT`, `READ COMMITTED`
//! transactions, whole-second timestamps that never land in the future,
//! and migrations across restarts with the migration lock held by a guard
//! (DDL commits implicitly). Raw SQL here only changes the test database.

use crate::common::{self, flow::Fixture};

use std::time::Duration;

use entity::{enums::UserType, group_members, tenants, users};
use migration::{Migrator, MigratorTrait};
use oauth_server::{
    db::{self, errors},
    directory::{self, NewTenant},
};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ConnectionTrait, Database, EntityTrait, IntoActiveModel,
    PaginatorTrait,
};
use uuid::Uuid;

fn user(tenant_id: Uuid, email: &str) -> users::ActiveModel {
    users::ActiveModel {
        id: Set(Uuid::now_v7()),
        tenant_id: Set(tenant_id),
        user_type: Set(UserType::Member),
        email: Set(email.into()),
        email_verified: Set(false),
        display_name: Set(email.into()),
        must_change_password: Set(false),
        disabled: Set(false),
        managed: Set(false),
        ..Default::default()
    }
}

#[tokio::test]
async fn a_database_without_the_binary_collation_is_refused() {
    common::require_backend!(MySql, "a MySQL server requirement");
    let test_db = common::start_db().await;
    let name = url::Url::parse(&test_db.url).unwrap().path()[1..].to_owned();
    let raw = Database::connect(&test_db.url).await.unwrap();
    raw.execute_unprepared(&format!(
        "ALTER DATABASE `{name}` COLLATE utf8mb4_0900_ai_ci"
    ))
    .await
    .unwrap();
    raw.close().await.unwrap();
    let err = db::connect(&test_db.url).await.unwrap_err();
    assert!(format!("{err:#}").contains("utf8mb4_0900_bin"), "{err:#}");
}

#[tokio::test]
async fn unique_keys_are_recognised_by_name_and_foreign_keys_hold() {
    common::require_backend!(MySql, "MySQL's error messages and numbers");
    let (_db, conn, config) = common::migrated_db().await;
    let tenant = directory::create_tenant(
        &conn,
        &config,
        NewTenant {
            slug: "fabrikam",
            display_name: "F",
        },
    )
    .await
    .unwrap();
    let err = user(Uuid::now_v7(), "orphan@example.com")
        .insert(&conn)
        .await
        .unwrap_err();
    assert!(errors::violates_foreign_key(&err), "{err}");

    user(tenant.id, "ann@example.com")
        .insert(&conn)
        .await
        .unwrap();
    let err = user(tenant.id, "ANN@example.com")
        .insert(&conn)
        .await
        .unwrap_err();
    assert!(
        errors::violates_unique(&err, &errors::USERS_TENANT_EMAIL),
        "{err}"
    );
    assert!(!errors::violates_unique(&err, &errors::TENANTS_SLUG));

    // The API's 409 for a taken slug comes from the key's name.
    let taken = directory::create_tenant(
        &conn,
        &config,
        NewTenant {
            slug: "fabrikam",
            display_name: "F2",
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(taken, directory::DirectoryError::SlugTaken(_)),
        "{taken:?}"
    );

    // InnoDB checks foreign keys at once; the cascade still empties the tenant.
    tenants::Entity::delete_by_id(tenant.id)
        .exec(&conn)
        .await
        .unwrap();
    assert_eq!(users::Entity::find().count(&conn).await.unwrap(), 0);
}

#[tokio::test]
async fn insert_absent_says_exactly_whether_it_inserted() {
    common::require_backend!(MySql, "MySQL's stand-in for ON CONFLICT DO NOTHING");
    let f = Fixture::new().await;
    let row = || group_members::ActiveModel {
        tenant_id: Set(f.tenant.id),
        group_id: Set(f.group),
        user_id: Set(f.user.id),
        managed: Set(false),
        manual: Set(true),
        idp_id: Set(None),
        ..Default::default()
    };
    let key = [
        group_members::Column::GroupId,
        group_members::Column::UserId,
    ];
    group_members::Entity::delete_many()
        .exec(&f.db)
        .await
        .unwrap();
    assert!(db::insert_absent(&f.db, row(), &key).await.unwrap());
    // Inside a transaction too, which the duplicate doesn't end.
    let txn = db::begin(&f.db).await.unwrap();
    assert!(!db::insert_absent(&txn, row(), &key).await.unwrap());
    assert_eq!(group_members::Entity::find().count(&txn).await.unwrap(), 1);
    txn.commit().await.unwrap();
    // A missing parent is still an error, not "already there".
    let mut orphan = row();
    orphan.group_id = Set(Uuid::now_v7());
    assert!(db::insert_absent(&f.db, orphan, &key).await.is_err());
}

/// A plain read after another transaction committed sees the commit (as on
/// Postgres), which InnoDB's default REPEATABLE READ would hide.
#[tokio::test]
async fn transactions_read_committed_rows() {
    common::require_backend!(MySql, "the isolation level db::begin sets on MySQL");
    let f = Fixture::new().await;
    let reader = db::begin(&f.db).await.unwrap();
    let before = tenants::Entity::find_by_id(f.tenant.id)
        .one(&reader)
        .await
        .unwrap()
        .unwrap();
    let mut row = before.clone().into_active_model();
    row.display_name = Set("Renamed".into());
    row.update(&f.db).await.unwrap();
    let after = tenants::Entity::find_by_id(f.tenant.id)
        .one(&reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.display_name, "Renamed");
    // A savepoint inside it doesn't try to change the level (MySQL refuses).
    let inner = db::begin(&reader).await.unwrap();
    inner.commit().await.unwrap();
    reader.commit().await.unwrap();
}

#[tokio::test]
async fn stored_times_are_whole_seconds_never_later_than_written() {
    common::require_backend!(MySql, "MySQL's timestamp precision");
    let f = Fixture::new().await;
    // .999: rounded, it would be the next second.
    let base = common::stored_now();
    let written = base + chrono::Duration::milliseconds(999);
    let mut row = f.tenant.clone().into_active_model();
    row.created_at = Set(written);
    row.update(&f.db).await.unwrap();
    let stored = tenants::Entity::find_by_id(f.tenant.id)
        .one(&f.db)
        .await
        .unwrap()
        .unwrap()
        .created_at;
    assert_eq!(stored, base);
}

#[tokio::test]
async fn migrations_run_once_across_restarts_and_wait_for_the_guard() {
    common::require_backend!(MySql, "the guard transaction only MySQL migrates under");
    let test_db = common::start_db().await;
    let conn = db::connect(&test_db.url).await.unwrap();
    // Another replica holds the migration lock: this one waits for it.
    let holder = common::hold_migration_lock(&conn).await;
    let migrating = tokio::spawn({
        let conn = conn.clone();
        async move { db::migrate(&conn).await }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!migrating.is_finished(), "migrated beside the lock holder");
    holder.rollback().await.unwrap();
    migrating.await.unwrap().unwrap();
    // Restarts (new pools) find nothing to do.
    for _ in 0..2 {
        let restarted = db::connect(&test_db.url).await.unwrap();
        db::migrate(&restarted).await.unwrap();
        db::ensure_migrated(&restarted).await.unwrap();
        assert!(
            Migrator::get_pending_migrations(&restarted)
                .await
                .unwrap()
                .is_empty()
        );
        restarted.close().await.unwrap();
    }
}
