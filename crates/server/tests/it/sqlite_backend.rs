//! The SQLite backend, on a SQLite database whatever `TEST_BACKEND` says:
//! foreign keys and cascades hold, writers are serialized by `db::begin`
//! (`BEGIN IMMEDIATE`) so two read-then-write transactions both complete
//! (and why a deferred one wouldn't), named locks, restarts, and a sign-in
//! → token → refresh smoke.

use crate::common::{self, flow::Fixture};

use std::time::Duration;

use entity::{enums::UserType, locks, tenants, users};
use migration::{Migrator, MigratorTrait};
use oauth_server::{
    db::{self, locks as named},
    directory::{self, NewTenant},
};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, DatabaseConnection, EntityTrait, IntoActiveModel,
    PaginatorTrait,
};
use serde_json::Value;
use uuid::Uuid;

async fn migrated() -> (common::TestDb, DatabaseConnection) {
    let file = common::start_sqlite();
    let conn = db::connect(&file.url).await.unwrap();
    db::migrate(&conn).await.unwrap();
    (file, conn)
}

async fn add_tenant(conn: &impl sea_orm::TransactionTrait, slug: &str) -> tenants::Model {
    let config = common::test_config("sqlite://unused.db", common::PUBLIC_URL);
    let new = NewTenant {
        slug,
        display_name: "T",
    };
    directory::create_tenant(conn, &config, new).await.unwrap()
}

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
async fn foreign_keys_refuse_orphans_and_cascade() {
    let (_file, conn) = migrated().await;
    let err = user(Uuid::now_v7(), "orphan@example.com")
        .insert(&conn)
        .await
        .unwrap_err();
    assert!(
        oauth_server::db::errors::violates_foreign_key(&err),
        "{err}"
    );

    let tenant = add_tenant(&conn, "fabrikam").await;
    user(tenant.id, "ann@example.com")
        .insert(&conn)
        .await
        .unwrap();
    // The same email (key) again: the unique key is recognised by its columns.
    let err = user(tenant.id, "ANN@example.com")
        .insert(&conn)
        .await
        .unwrap_err();
    assert!(
        db::errors::violates_unique(&err, &db::errors::USERS_TENANT_EMAIL),
        "{err}"
    );
    assert!(!db::errors::violates_unique(
        &err,
        &db::errors::TENANTS_SLUG
    ));

    tenants::Entity::delete_by_id(tenant.id)
        .exec(&conn)
        .await
        .unwrap();
    assert_eq!(users::Entity::find().count(&conn).await.unwrap(), 0);
}

/// Two transactions that read a row and then write it from what they read.
/// Through `db::begin` the second waits at `BEGIN` until the first commits,
/// then reads the committed value: both complete and no update is lost.
#[tokio::test]
async fn writers_are_serialized_and_read_then_write_never_deadlocks() {
    let (_file, conn) = migrated().await;
    let tenant = add_tenant(&conn, "fabrikam").await;

    let first = db::begin(&conn).await.unwrap();
    let read = tenants::Entity::find_by_id(tenant.id)
        .one(&first)
        .await
        .unwrap()
        .unwrap();
    let second = tokio::spawn({
        let conn = conn.clone();
        async move {
            let txn = db::begin(&conn).await?;
            let row = tenants::Entity::find_by_id(tenant.id)
                .one(&txn)
                .await?
                .expect("tenant");
            let name = format!("{}+second", row.display_name);
            let mut row = row.into_active_model();
            row.display_name = Set(name);
            row.update(&txn).await?;
            txn.commit().await
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !second.is_finished(),
        "a second writer ran beside the first"
    );

    let name = format!("{}+first", read.display_name);
    let mut row = read.into_active_model();
    row.display_name = Set(name);
    row.update(&first).await.unwrap();
    first.commit().await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), second)
        .await
        .expect("the second writer never got the lock")
        .unwrap()
        .expect("the second writer failed");

    let stored = tenants::Entity::find_by_id(tenant.id)
        .one(&conn)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.display_name, "T+first+second");
}

/// What `db::begin` avoids: deferred transactions take the write lock only
/// at their first write, so after both read, the one writing second holds
/// a stale snapshot and fails at once (SQLITE_BUSY) instead of waiting.
#[tokio::test]
#[allow(clippy::disallowed_methods)]
async fn deferred_read_then_write_transactions_conflict() {
    use sea_orm::TransactionTrait;

    let (_file, conn) = migrated().await;
    let tenant = add_tenant(&conn, "fabrikam").await;
    let rename = |name: &str| tenants::ActiveModel {
        id: Set(tenant.id),
        display_name: Set(name.into()),
        ..Default::default()
    };

    let first = conn.begin().await.unwrap();
    let second = conn.begin().await.unwrap();
    for txn in [&first, &second] {
        tenants::Entity::find_by_id(tenant.id)
            .one(txn)
            .await
            .unwrap()
            .unwrap();
    }
    rename("first").update(&first).await.unwrap();
    first.commit().await.unwrap();
    let err = rename("second").update(&second).await.unwrap_err();
    assert!(err.to_string().contains("locked"), "{err}");
}

#[tokio::test]
async fn take_waits_for_the_writer_and_try_take_always_succeeds() {
    let (_file, conn) = migrated().await;
    let holder = db::begin(&conn).await.unwrap();
    named::take(&holder, "test:a").await.unwrap();

    let waiter = tokio::spawn({
        let conn = conn.clone();
        async move {
            let txn = db::begin(&conn).await?;
            named::take(&txn, "test:a").await?;
            txn.commit().await?;
            anyhow::Ok(())
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiter.is_finished(), "take did not wait for the holder");
    holder.commit().await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), waiter)
        .await
        .expect("take still waiting after the holder committed")
        .unwrap()
        .unwrap();

    // Single instance, writers serialized: no other transaction can hold a
    // job's lock while this one runs, and the try writes nothing.
    let txn = db::begin(&conn).await.unwrap();
    assert!(named::try_take(&conn, &txn, "job:test").await.unwrap());
    assert!(named::try_take(&conn, &txn, "job:test").await.unwrap());
    txn.commit().await.unwrap();
    let names: Vec<String> = locks::Entity::find()
        .all(&conn)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.name)
        .collect();
    assert!(!names.contains(&"job:test".to_owned()), "{names:?}");
    assert!(names.contains(&"test:a".to_owned()), "{names:?}");
}

#[tokio::test]
async fn migrations_are_idempotent_across_restarts() {
    let (file, conn) = migrated().await;
    let tenant = add_tenant(&conn, "fabrikam").await;
    db::migrate(&conn).await.unwrap();
    conn.close().await.unwrap();

    // A restart: a new pool on the same file.
    let conn = db::connect(&file.url).await.unwrap();
    db::migrate(&conn).await.unwrap();
    db::ensure_migrated(&conn).await.unwrap();
    let pending = Migrator::get_pending_migrations(&conn).await.unwrap();
    assert!(pending.is_empty());
    let applied = Migrator::get_applied_migrations(&conn).await.unwrap();
    assert_eq!(applied.len(), Migrator::migrations().len());
    assert!(
        tenants::Entity::find_by_id(tenant.id)
            .one(&conn)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn sign_in_token_and_refresh() {
    let f = Fixture::sqlite().await;
    let (_browser, tokens) = f
        .web_tokens(
            "openid offline_access api://orders/Orders.Read",
            "ann@example.com",
        )
        .await;
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let claims = f
        .verify_jwt(tokens["access_token"].as_str().unwrap(), "api://orders")
        .await;
    assert_eq!(claims["scp"], Value::from("Orders.Read"));

    let (status, rotated) = f.refresh(refresh, None).await;
    assert_eq!(status, 200, "{rotated}");
    assert_ne!(rotated["refresh_token"].as_str().unwrap(), refresh);
    // The old refresh token is spent: reusing it fails.
    let (status, _) = f.refresh(refresh, None).await;
    assert_eq!(status, 400);
}

/// A job's guard transaction (`db::begin_guard`) holds its leader lock but
/// not the write lock: the work it guards runs in transactions of its own.
#[tokio::test]
async fn a_guard_transaction_does_not_block_the_work_it_guards() {
    let (_file, conn) = migrated().await;
    let guard = db::begin_guard(&conn).await.unwrap();
    assert!(named::try_take(&conn, &guard, "job:test").await.unwrap());
    let work = tokio::time::timeout(Duration::from_secs(2), async {
        let txn = db::begin(&conn).await?;
        add_tenant(&txn, "fabrikam").await;
        txn.commit().await
    })
    .await
    .expect("the work waited for its guard");
    work.unwrap();
    guard.commit().await.unwrap();
}
