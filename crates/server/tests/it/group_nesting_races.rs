//! Concurrent nesting writes of one tenant serialize on its nesting lock:
//! two opposite edges can't both pass the cycle check.

use std::time::Duration;

use crate::common::{
    flow::Fixture,
    nesting::{admin, group, nest},
};
use axum::http::StatusCode;
use oauth_server::directory::{DirectoryError, nesting};

#[tokio::test]
async fn an_opposite_edge_waits_for_the_first_and_then_fails() {
    let f = Fixture::new().await;
    let token = admin(&f).await;
    let (a, b) = (group(&f, &token, "A").await, group(&f, &token, "B").await);
    let tenant = f.tenant.id;

    let first = oauth_server::db::begin(&f.db).await.unwrap();
    nesting::lock(&first, tenant).await.unwrap();
    assert!(
        nesting::insert_edge(&first, tenant, a, b, false)
            .await
            .unwrap()
    );
    let db = f.db.clone();
    let second = tokio::spawn(async move {
        let txn = oauth_server::db::begin(&db).await.unwrap();
        nesting::lock(&txn, tenant).await.unwrap();
        let out = nesting::insert_edge(&txn, tenant, b, a, false).await;
        txn.commit().await.unwrap();
        out
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!second.is_finished(), "the second write waits for the lock");
    first.commit().await.unwrap();
    match second.await.unwrap() {
        Err(DirectoryError::Invalid(msg)) => assert_eq!(msg, nesting::CYCLE),
        other => panic!("expected the cycle refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn concurrent_api_writes_never_close_a_cycle() {
    let f = Fixture::new().await;
    let token = admin(&f).await;
    for round in 0..5 {
        let a = group(&f, &token, &format!("A{round}")).await;
        let b = group(&f, &token, &format!("B{round}")).await;
        let ((one, _), (two, _)) = tokio::join!(nest(&f, &token, a, b), nest(&f, &token, b, a));
        let mut got = [one, two];
        got.sort();
        assert_eq!(got, [StatusCode::NO_CONTENT, StatusCode::BAD_REQUEST]);
    }
}
