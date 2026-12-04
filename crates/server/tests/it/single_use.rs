//! Single-use values consumed by many concurrent requests at once: exactly
//! one gets each, on every backend (they read the row, then a conditional
//! DELETE / UPDATE decides — no `RETURNING` on MySQL).

use crate::common::flow::Fixture;

use entity::enums::{EmailTokenPurpose, WebauthnPurpose};
use oauth_server::{mail::tokens, passkey::challenge};

const RACERS: usize = 8;

/// Runs `consume` `RACERS` times concurrently; how many got the value.
async fn winners<F, Fut>(consume: F) -> usize
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool> + Send + 'static,
{
    let racers: Vec<_> = (0..RACERS).map(|_| tokio::spawn(consume())).collect();
    let mut won = 0;
    for racer in racers {
        if racer.await.unwrap() {
            won += 1;
        }
    }
    won
}

#[tokio::test]
async fn a_passkey_challenge_is_consumed_once() {
    let f = Fixture::new().await;
    let scope = challenge::Scope::User {
        purpose: WebauthnPurpose::Register,
        user_id: f.user.id,
    };
    let issued = challenge::issue(&f.db, f.tenant.id, scope).await.unwrap();
    let won = winners(|| {
        let (db, tenant, issued) = (f.db.clone(), f.tenant.id, issued.clone());
        async move {
            challenge::consume(&db, tenant, &issued, scope)
                .await
                .unwrap()
                .is_some()
        }
    })
    .await;
    assert_eq!(won, 1);
    assert!(
        challenge::consume(&f.db, f.tenant.id, &issued, scope)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn an_email_link_is_consumed_once() {
    let f = Fixture::new().await;
    let purposes = [EmailTokenPurpose::Reset];
    let token = tokens::issue(&f.db, &f.user, EmailTokenPurpose::Reset, None)
        .await
        .unwrap();
    let won = winners(|| {
        let (db, tenant, token) = (f.db.clone(), f.tenant.id, token.clone());
        async move {
            let used = tokens::consume(&db, tenant, &token, &purposes)
                .await
                .unwrap();
            if let Some(row) = &used {
                assert!(row.consumed_at.is_some());
            }
            used.is_some()
        }
    })
    .await;
    assert_eq!(won, 1);
    assert!(
        tokens::peek(&f.db, f.tenant.id, &token, &purposes)
            .await
            .unwrap()
            .is_none()
    );
}
