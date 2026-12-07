//! Realm tenants (`apex_realm`, also any other placement via [`add_placed`]):
//! tenants at `{PUBLIC_URL}/realms/{slug}`
//! next to the fixture's subdomain tenant, each with a user `ann` and a
//! confidential `web-app`.

use axum::http::StatusCode;
use entity::{
    enums::{AccessTokenFormat, ClientType, SigningAlg, TenantPlacement},
    tenants,
};
use oauth_server::directory::{self, NewTenant, TenantAddress};
use serde_json::{Value, json};

use super::{
    PUBLIC_URL,
    browser::{Browser, authorize_url, query_of},
    flow::{Fixture, PASSWORD, VERIFIER, WEB_CB},
    seed::{add_app, add_secret, add_user},
};

pub const EMAIL: &str = "ann@example.com";

/// `{PUBLIC_URL}/realms/{slug}{path}`.
pub fn realm(slug: &str, path: &str) -> String {
    format!("{PUBLIC_URL}/realms/{slug}{path}")
}

pub struct Realm {
    pub tenant: tenants::Model,
    pub web_secret: String,
}

/// Creates realm tenant `slug` with `ann` (password [`PASSWORD`]) and
/// `web-app` (redirect [`WEB_CB`]).
pub async fn add_realm(f: &Fixture, slug: &str) -> Realm {
    add_placed(f, slug, TenantPlacement::ApexRealm, None).await
}

/// [`add_realm`] placed `placement` (on `host`).
pub async fn add_placed(
    f: &Fixture,
    slug: &str,
    placement: TenantPlacement,
    host: Option<&str>,
) -> Realm {
    let new = NewTenant {
        slug,
        display_name: slug,
    };
    let address = TenantAddress::new(&f.config.public_url, placement, host).unwrap();
    let tenant = directory::create_tenant_placed(&f.db, &f.config, new, &address)
        .await
        .unwrap();
    add_user(&f.db, tenant.id, EMAIL, false).await;
    let web = add_app(
        &f.db,
        tenant.id,
        "web-app",
        ClientType::Confidential,
        None,
        AccessTokenFormat::Jwt,
        SigningAlg::Rs256,
    )
    .await;
    let web_secret = add_secret(&f.db, &web).await;
    Realm { tenant, web_secret }
}

/// Authorize at `base` (a tenant's base URL) up to its login page; the tx
/// id.
pub async fn start_at(browser: &mut Browser, base: &str) -> String {
    let url = format!("{base}{}", authorize_url("web-app", WEB_CB, "openid", &[]));
    let (status, location, body) = browser.get(&url).await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let location = location.unwrap();
    location
        .strip_prefix(&format!("{base}/login?tx="))
        .unwrap_or_else(|| panic!("login page outside {base}: {location}"))
        .to_owned()
}

/// [`start_at`] realm `slug`.
pub async fn start(browser: &mut Browser, slug: &str) -> String {
    start_at(browser, &realm(slug, "")).await
}

/// The origin of URL `url` (`scheme://authority`).
pub fn origin_of(url: &str) -> &str {
    let authority = url.find("://").map_or(0, |i| i + 3);
    url.get(authority..)
        .and_then(|rest| rest.find('/'))
        .map_or(url, |end| &url[..authority + end])
}

/// Signs in at `base` (password, then consent if asked) with `base`'s
/// origin; the code, checking `iss` = `base`.
pub async fn sign_in_at(browser: &mut Browser, base: &str) -> String {
    let origin = origin_of(base);
    let tx = start_at(browser, base).await;
    let step = |name: &str| format!("{base}/api/authn/tx/{tx}/{name}");
    let creds = json!({ "email": EMAIL, "password": PASSWORD });
    let (status, _, mut resp) = browser.post_json(&step("password"), &creds, origin).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    if resp["step"] == "consent" {
        let approve = json!({ "approve": true, "scopes": ["openid"] });
        (_, _, resp) = browser.post_json(&step("consent"), &approve, origin).await;
    }
    let redirect = resp["redirect"]
        .as_str()
        .unwrap_or_else(|| panic!("{resp}"));
    let q = query_of(redirect);
    assert_eq!(q.get("iss").map(String::as_str), Some(base), "{redirect}");
    q["code"].clone()
}

/// [`sign_in_at`] realm `slug`.
pub async fn sign_in(browser: &mut Browser, slug: &str) -> String {
    sign_in_at(browser, &realm(slug, "")).await
}

/// Redeems `code` at realm `slug`'s token endpoint.
pub async fn redeem(f: &Fixture, r: &Realm, code: &str) -> (StatusCode, Value) {
    redeem_at(f, r, &realm(&r.tenant.slug, ""), code).await
}

/// Redeems `code` at the token endpoint under `base`.
pub async fn redeem_at(f: &Fixture, r: &Realm, base: &str, code: &str) -> (StatusCode, Value) {
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", WEB_CB),
        ("code_verifier", VERIFIER),
    ];
    let basic = Some(("web-app", r.web_secret.as_str()));
    let token = format!("{base}/oauth2/token");
    let (status, _, body) = f.post_form(&token, &form, basic).await;
    (status, body)
}
