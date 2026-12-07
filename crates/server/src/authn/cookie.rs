//! The cookies of the sign-in flow. All use the `__Host-` prefix: the
//! browser then insists on `Secure`, `Path=/` and no `Domain`, so a sibling
//! subdomain can't plant ("toss") a cookie that shadows ours.
//!
//! - `__Host-oauth_sid`: the browser session of the tenant whose host set
//!   it (host-only cookies: every tenant has its own host, so its own jar).
//! - `__Host-oauth_tx`: binds login transactions to the browser that
//!   started them. Each `/authorize` refreshes its `Max-Age`; it is never
//!   cleared explicitly, so parallel sign-ins in several tabs work.
//!
//! - `__Host-oauth_dev`: a random per-browser device id (1 year), so a
//!   sign-in from a browser the user never used can be notified.
//!
//! All `HttpOnly`, `SameSite=Lax` (sent on the relying party's top-level GET
//! to `/authorize`, not on cross-site POSTs). With `COOKIE_SECURE=false`
//! (plain-http dev) `Secure` and the prefix (which requires `Secure`) are
//! dropped; names and `Path=/` stay the same otherwise.
//!
//! Realm tenants share their host's jar, so their names carry the slug
//! (`__Host-oauth_sid_{slug}`, …): signing in to one realm never replaces
//! another's (or the host's root tenant's) cookie. Still `Path=/` — a
//! `Path=/realms/{slug}` would add no isolation (any page of the origin
//! can read and write every path's cookies through script) and `__Host-`
//! requires `Path=/`.

use anyhow::Context;
use axum::http::{HeaderMap, HeaderValue, header};

use entity::tenants;

use super::tx::TX_TTL_MINUTES;
use crate::config::Config;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Session,
    TxBinding,
    Device,
}

/// Lifetime of the device cookie (and of its `known_devices` row).
pub const DEVICE_TTL_DAYS: i64 = 365;

/// The cookie's name for `tenant`: realm tenants append `_{slug}`.
pub fn name(config: &Config, tenant: &tenants::Model, kind: Kind) -> String {
    let prefix = if config.cookie_secure { "__Host-" } else { "" };
    let base = match kind {
        Kind::Session => "oauth_sid",
        Kind::TxBinding => "oauth_tx",
        Kind::Device => "oauth_dev",
    };
    if tenant.placement.is_realm() {
        format!("{prefix}{base}_{}", tenant.slug)
    } else {
        format!("{prefix}{base}")
    }
}

fn build(
    config: &Config,
    tenant: &tenants::Model,
    kind: Kind,
    value: &str,
    max_age: i64,
) -> anyhow::Result<HeaderValue> {
    let secure = if config.cookie_secure { "; Secure" } else { "" };
    let raw = format!(
        "{}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}",
        name(config, tenant, kind),
    );
    HeaderValue::from_str(&raw).context("building cookie")
}

pub fn set(
    config: &Config,
    tenant: &tenants::Model,
    kind: Kind,
    value: &str,
) -> anyhow::Result<HeaderValue> {
    let max_age = match kind {
        Kind::Session => i64::from(config.session_ttl_hours) * 3600,
        Kind::TxBinding => TX_TTL_MINUTES * 60,
        Kind::Device => DEVICE_TTL_DAYS * 86_400,
    };
    build(config, tenant, kind, value, max_age)
}

/// Same name and attributes as [`set`], so the browser replaces the cookie.
pub fn clear(config: &Config, tenant: &tenants::Model, kind: Kind) -> anyhow::Result<HeaderValue> {
    build(config, tenant, kind, "", 0)
}

/// At most this many values of one cookie are considered: each costs a DB
/// lookup, and a client could otherwise repeat a name thousands of times.
pub const MAX_VALUES: usize = 4;

/// The values of the cookie (a browser may send several; capped).
pub fn read<'a>(
    headers: &'a HeaderMap,
    config: &Config,
    tenant: &tenants::Model,
    kind: Kind,
) -> impl Iterator<Item = &'a str> {
    let name = name(config, tenant, kind);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(move |pair| {
            let (k, v) = pair.trim().split_once('=')?;
            (k == name && !v.is_empty()).then_some(v)
        })
        .take(MAX_VALUES)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use entity::enums::TenantPlacement;

    use super::*;
    use crate::config::test_tenant;

    fn host() -> tenants::Model {
        test_tenant("acme", TenantPlacement::Subdomain, None)
    }

    fn config(public_url: &str, secure: bool) -> Config {
        let env = HashMap::from([
            ("DATABASE_URL", "postgres://x".to_owned()),
            ("PUBLIC_URL", public_url.to_owned()),
            (
                "OAUTH_MASTER_KEY",
                "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=".to_owned(),
            ),
            ("COOKIE_SECURE", secure.to_string()),
        ]);
        Config::from_lookup(|k| env.get(k).cloned()).unwrap()
    }

    #[test]
    fn host_prefixed_cookies() {
        let c = config("https://id.example.com", true);
        let v = set(&c, &host(), Kind::Session, "tok").unwrap();
        assert_eq!(
            v.to_str().unwrap(),
            "__Host-oauth_sid=tok; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax; Secure"
        );
        let v = set(&c, &host(), Kind::TxBinding, "b").unwrap();
        assert_eq!(
            v.to_str().unwrap(),
            "__Host-oauth_tx=b; Path=/; Max-Age=900; HttpOnly; SameSite=Lax; Secure"
        );
        let v = set(&c, &host(), Kind::Device, "d").unwrap();
        assert_eq!(
            v.to_str().unwrap(),
            "__Host-oauth_dev=d; Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax; Secure"
        );
        let cleared = clear(&c, &host(), Kind::Session).unwrap();
        assert_eq!(
            cleared.to_str().unwrap(),
            "__Host-oauth_sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure"
        );
    }

    #[test]
    fn dev_cookies_drop_secure_and_prefix() {
        let c = config("http://localhost:8080", false);
        let v = set(&c, &host(), Kind::Session, "tok").unwrap();
        assert_eq!(
            v.to_str().unwrap(),
            "oauth_sid=tok; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax"
        );
        assert_eq!(name(&c, &host(), Kind::TxBinding), "oauth_tx");
    }

    #[test]
    fn reads_cookie_values() {
        let c = config("http://localhost", false);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; oauth_sid=x; oauth_sid_other=z; oauth_tx="),
        );
        headers.append(header::COOKIE, HeaderValue::from_static("oauth_sid=y"));
        let values: Vec<_> = read(&headers, &c, &host(), Kind::Session).collect();
        assert_eq!(values, ["x", "y"]);
        assert_eq!(read(&headers, &c, &host(), Kind::TxBinding).count(), 0);
    }

    #[test]
    fn repeated_values_are_capped() {
        let c = config("http://localhost", false);
        let line = vec!["oauth_tx=v"; 3000].join("; ");
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_str(&line).unwrap());
        assert_eq!(
            read(&headers, &c, &host(), Kind::TxBinding).count(),
            MAX_VALUES
        );
    }

    #[test]
    fn realm_tenants_have_their_own_names() {
        let c = config("https://id.example.com", true);
        let realm = test_tenant("acme", TenantPlacement::ApexRealm, None);
        assert_eq!(name(&c, &realm, Kind::Session), "__Host-oauth_sid_acme");
        assert_eq!(name(&c, &realm, Kind::TxBinding), "__Host-oauth_tx_acme");
        assert_eq!(name(&c, &realm, Kind::Device), "__Host-oauth_dev_acme");
        let apex = test_tenant("root", TenantPlacement::Apex, None);
        assert_eq!(name(&c, &apex, Kind::Session), "__Host-oauth_sid");
        let v = set(&c, &realm, Kind::Session, "tok").unwrap();
        assert_eq!(
            v.to_str().unwrap(),
            "__Host-oauth_sid_acme=tok; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax; Secure"
        );
        // Each reads only its own cookie off the shared jar.
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static(
                "__Host-oauth_sid=root; __Host-oauth_sid_acme=a; __Host-oauth_sid_globex=g",
            ),
        );
        let globex = test_tenant("globex", TenantPlacement::ApexRealm, None);
        assert_eq!(
            read(&headers, &c, &realm, Kind::Session).collect::<Vec<_>>(),
            ["a"]
        );
        assert_eq!(
            read(&headers, &c, &globex, Kind::Session).collect::<Vec<_>>(),
            ["g"]
        );
        assert_eq!(
            read(&headers, &c, &apex, Kind::Session).collect::<Vec<_>>(),
            ["root"]
        );
    }
}
