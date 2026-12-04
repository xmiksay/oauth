//! Named locks (`db::locks`, rows of the `locks` table): a holder makes
//! `take` wait and `try_take` skip until its transaction commits or rolls
//! back; jobs and outbox runs skip while another replica holds theirs;
//! `oauth apply` serializes per tenant; replicas migrating a fresh database
//! at once serialize.

use crate::common::{self, flow::Fixture};

use std::time::Duration;

use chrono::Utc;
use entity::enums::Channel;
use migration::{Migrator, MigratorTrait};
use oauth_server::{
    db::{self, locks},
    jobs::{self, outbox, sweeper},
    provision::{self, Options},
};
use sea_orm::{DatabaseConnection, TransactionTrait};
use tokio::task::JoinHandle;

/// Waits briefly: `task` must still be blocked.
async fn assert_waiting<T>(task: &JoinHandle<T>, what: &str) {
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!task.is_finished(), "{what} did not wait for the lock");
}

async fn finishes<T>(task: JoinHandle<T>, what: &str) -> T {
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap_or_else(|_| panic!("{what} still waiting after the lock was released"))
        .unwrap()
}

async fn migrated() -> (common::TestDb, DatabaseConnection) {
    let pg = common::start_postgres().await;
    let conn = db::connect(&pg.url).await.unwrap();
    db::migrate(&conn).await.unwrap();
    (pg, conn)
}

#[tokio::test]
async fn take_waits_and_try_take_skips_until_the_holder_ends() {
    let (_pg, conn) = migrated().await;
    // A name used for the first time is created and taken.
    let holder = conn.begin().await.unwrap();
    assert!(locks::try_take(&conn, &holder, "test:a").await.unwrap());

    let waiter = tokio::spawn({
        let conn = conn.clone();
        async move {
            let txn = conn.begin().await.unwrap();
            locks::take(&txn, "test:a").await.unwrap();
            txn
        }
    });
    assert_waiting(&waiter, "take").await;
    let other = conn.begin().await.unwrap();
    assert!(!locks::try_take(&conn, &other, "test:a").await.unwrap());
    // Other names are independent.
    assert!(locks::try_take(&conn, &other, "test:b").await.unwrap());
    other.rollback().await.unwrap();

    // Released at commit: the waiter gets it, and holds it in turn.
    holder.commit().await.unwrap();
    let second = finishes(waiter, "take").await;
    let probe = conn.begin().await.unwrap();
    assert!(!locks::try_take(&conn, &probe, "test:a").await.unwrap());
    probe.rollback().await.unwrap();

    // Released at rollback too.
    second.rollback().await.unwrap();
    let probe = conn.begin().await.unwrap();
    assert!(locks::try_take(&conn, &probe, "test:a").await.unwrap());
    probe.commit().await.unwrap();
}

#[tokio::test]
async fn jobs_and_outbox_runs_skip_while_another_replica_holds_their_lock() {
    let (_pg, conn) = migrated().await;
    let now = Utc::now().fixed_offset();

    let holder = conn.begin().await.unwrap();
    assert!(
        jobs::try_lock(&conn, &holder, jobs::SWEEPER_LOCK)
            .await
            .unwrap()
    );
    assert!(
        jobs::try_lock(&conn, &holder, outbox::policy(Channel::Email).lock)
            .await
            .unwrap()
    );
    assert_eq!(sweeper::run_once(&conn).await.unwrap(), None);
    assert_eq!(
        outbox::claim(&conn, now, Channel::Email).await.unwrap(),
        None
    );
    // Each channel has its own leader lock.
    assert!(
        outbox::claim(&conn, now, Channel::Telegram)
            .await
            .unwrap()
            .is_some()
    );

    holder.rollback().await.unwrap();
    assert!(sweeper::run_once(&conn).await.unwrap().is_some());
    assert!(
        outbox::claim(&conn, now, Channel::Email)
            .await
            .unwrap()
            .is_some()
    );
}

const APPLY: &str = r"
tenant: contoso
applications:
  - client_id: locked-app
    display_name: Locked
";

#[tokio::test]
async fn apply_waits_for_another_apply_of_the_tenant() {
    let f = Fixture::new().await;
    let holder = f.db.begin().await.unwrap();
    locks::take(&holder, &locks::per_tenant("apply", f.tenant.id))
        .await
        .unwrap();

    let apply = tokio::spawn({
        let (db, config) = (f.db.clone(), f.config.clone());
        async move {
            let spec = provision::parse(APPLY).unwrap();
            provision::run(
                &db,
                &config,
                &spec,
                &Options { dry_run: false },
                &|_: &str| None,
            )
            .await
        }
    });
    assert_waiting(&apply, "apply").await;
    holder.rollback().await.unwrap();
    finishes(apply, "apply").await.unwrap();
    common::mgmt::app_by_client_id(&f.db, f.tenant.id, "locked-app").await;
}

#[tokio::test]
async fn replicas_migrating_a_fresh_database_at_once_serialize() {
    let pg = common::start_postgres().await;
    let conn = db::connect(&pg.url).await.unwrap();
    let starts: Vec<_> = (0..3)
        .map(|_| {
            let conn = conn.clone();
            tokio::spawn(async move { db::migrate(&conn).await })
        })
        .collect();
    for start in starts {
        finishes(start, "migrate").await.unwrap();
    }
    assert!(
        Migrator::get_pending_migrations(&conn)
            .await
            .unwrap()
            .is_empty()
    );
}
