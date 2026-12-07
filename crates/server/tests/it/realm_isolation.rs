//! Realm tenants share the apex's origin and cookie jar: a session of one
//! is never accepted by another realm, nor by the apex root tenant (and
//! back), whatever cookie name it is presented under.

use crate::common::{
    PUBLIC_URL,
    browser::{Browser, authorize_url},
    flow::{Fixture, T, WEB_CB},
    realm::{add_realm, realm, redeem, sign_in, sign_in_at, start},
};
use axum::http::StatusCode;

/// Authorize at `base`: `true` when it asks for a sign-in (no session
/// reused), `false` when it answers the client at once.
async fn asks_to_sign_in(browser: &mut Browser, base: &str) -> bool {
    let url = format!("{base}{}", authorize_url("web-app", WEB_CB, "openid", &[]));
    let (status, location, body) = browser.get(&url).await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let location = location.unwrap();
    if location.starts_with(&format!("{base}/login?tx=")) {
        return true;
    }
    assert!(location.starts_with(WEB_CB), "{location}");
    false
}

/// The browser's cookie `from` presented as `to` as well.
fn replay(browser: &mut Browser, from: &str, to: &str) {
    let value = browser.cookies[from].clone();
    browser.cookies.insert(to.to_owned(), value);
}

#[tokio::test]
async fn two_realms_never_share_a_session() {
    let f = Fixture::new().await;
    let acme = add_realm(&f, "acme").await;
    add_realm(&f, "globex").await;
    let mut browser = f.browser();
    let code = sign_in(&mut browser, "acme").await;
    assert_eq!(redeem(&f, &acme, &code).await.0, StatusCode::OK);
    assert!(browser.cookies.contains_key("__Host-oauth_sid_acme"));
    // acme reuses its session (no prompt), globex doesn't.
    assert!(!asks_to_sign_in(&mut browser, &realm("acme", "")).await);
    assert!(asks_to_sign_in(&mut browser, &realm("globex", "")).await);
    // Not even when acme's session token is sent under globex's name.
    replay(
        &mut browser,
        "__Host-oauth_sid_acme",
        "__Host-oauth_sid_globex",
    );
    assert!(asks_to_sign_in(&mut browser, &realm("globex", "")).await);
    // Nor an acme transaction with its binding: globex's login API
    // doesn't know it.
    let mut browser = f.browser();
    let tx = start(&mut browser, "acme").await;
    let tx_api = realm("acme", &format!("/api/authn/tx/{tx}"));
    assert_eq!(browser.get(&tx_api).await.0, StatusCode::OK);
    replay(
        &mut browser,
        "__Host-oauth_tx_acme",
        "__Host-oauth_tx_globex",
    );
    let (status, _, _) = browser
        .get(&realm("globex", &format!("/api/authn/tx/{tx}")))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_realm_and_the_apex_root_tenant_never_share_a_session() {
    let f = Fixture::with_env(&[("APEX_TENANT", T)], false).await;
    add_realm(&f, "acme").await;
    let mut browser = f.browser();

    // Sign in at the apex root tenant.
    sign_in_at(&mut browser, PUBLIC_URL).await;
    assert!(browser.cookies.contains_key("__Host-oauth_sid"));
    assert!(!asks_to_sign_in(&mut browser, PUBLIC_URL).await);

    // The realm on the same host doesn't take it, under either name.
    assert!(asks_to_sign_in(&mut browser, &realm("acme", "")).await);
    replay(&mut browser, "__Host-oauth_sid", "__Host-oauth_sid_acme");
    assert!(asks_to_sign_in(&mut browser, &realm("acme", "")).await);

    // And the other way round: a realm session leaves the root alone.
    let mut browser = f.browser();
    sign_in(&mut browser, "acme").await;
    assert!(asks_to_sign_in(&mut browser, PUBLIC_URL).await);
    replay(&mut browser, "__Host-oauth_sid_acme", "__Host-oauth_sid");
    assert!(asks_to_sign_in(&mut browser, PUBLIC_URL).await);
    // The realm's session survived the root tenant's lookups.
    assert!(!asks_to_sign_in(&mut browser, &realm("acme", "")).await);
}
