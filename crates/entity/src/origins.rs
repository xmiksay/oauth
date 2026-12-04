//! The web origins CORS allows for an app ([`effective_origins`], THE
//! derivation) and their index `application_origins` ([`sync`]).
//!
//! It lives with the entities so the index can't drift from the apps:
//! `applications`' `after_save` calls [`sync`] on the writing connection
//! (transaction) after every `ActiveModel::insert` / `update` / `save`, so
//! write apps only through those, never `Entity::insert` / `update_many` on
//! a column the derivation reads (`client_type`, `redirect_uris`,
//! `web_origins`, `allow_localhost_redirect`). Deleting an app cascades.
//! The server's `cors` module re-exports the derivation and validates input
//! with [`check_origin`].

use std::collections::BTreeSet;

use sea_orm::{ActiveValue::Set, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter};

use crate::{application_origins, applications, enums::ClientType};

/// The longest origin; also the width of `application_origins.origin`.
pub const MAX_ORIGIN_LEN: usize = 512;

const IP_LOOPBACK: &[&str] = &["127.0.0.1", "[::1]"];
const WITH_LOCALHOST: &[&str] = &["127.0.0.1", "[::1]", "localhost"];

/// The hosts a plain-`http` redirect URI may name: their port is ignored at
/// the authorization request (RFC 8252 §7.3) and they are valid web origins.
/// The IP literals always; `localhost` only for an app with
/// `allow_localhost_redirect` (RFC 8252 §8.3: it may resolve off-host).
/// The one source of the loopback rule for redirect URIs and CORS.
pub fn loopback_hosts(allow_localhost: bool) -> &'static [&'static str] {
    if allow_localhost {
        WITH_LOCALHOST
    } else {
        IP_LOOPBACK
    }
}

/// A web origin as a browser serializes it in `Origin`: `https://host[:port]`
/// or `http://<loopback>[:port]` ([`loopback_hosts`]). Lowercase, no default
/// port, no path, query, fragment, userinfo or wildcard; https hosts are DNS
/// names or IPv4 literals (internationalized names in punycode).
pub fn check_origin(origin: &str, allow_localhost: bool) -> Result<(), String> {
    let invalid = || {
        format!(
            "`{}` is not a valid web origin: use scheme://host[:port] with a lowercase \
             https scheme and host (plain http only for 127.0.0.1 / [::1]), no path, \
             trailing slash, query, fragment or wildcard, and no default port",
            origin.escape_debug()
        )
    };
    if origin.len() > MAX_ORIGIN_LEN || !origin.is_ascii() {
        return Err(invalid());
    }
    let (scheme, authority) = origin.split_once("://").ok_or_else(invalid)?;
    let default_port = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return Err(invalid()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (host, Some(port)),
        _ => (authority, None),
    };
    let port_ok = port.is_none_or(|p| {
        !p.starts_with('0')
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|n| n != default_port)
    });
    let host_ok = match scheme {
        "http" => loopback_hosts(allow_localhost).contains(&host),
        _ => dns_host(host),
    };
    if port_ok && host_ok {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Lowercase dot-separated labels of `a-z 0-9 -`, none empty or with a
/// leading / trailing `-`.
fn dns_host(host: &str) -> bool {
    (1..=253).contains(&host.len())
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// The origin a browser reports for pages under a (validated) redirect URI,
/// or `None` when it has none we would accept (custom schemes, IPv6 https
/// hosts, …). The host is lowercased and a default port dropped, as a
/// browser serializes it. `http://localhost` counts with `allow_localhost`
/// (the app's `allow_localhost_redirect`), like the loopback IPs always do.
pub fn origin_of(redirect_uri: &str, allow_localhost: bool) -> Option<String> {
    let (scheme, rest) = redirect_uri.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?.to_ascii_lowercase();
    let default = match scheme {
        "https" => ":443",
        "http" => ":80",
        _ => return None,
    };
    let authority = authority.strip_suffix(default).unwrap_or(&authority);
    let origin = format!("{scheme}://{authority}");
    check_origin(&origin, allow_localhost)
        .is_ok()
        .then_some(origin)
}

/// The app's effective allowed origins: explicit first, then (public
/// clients only — the SPAs) its redirect URIs' origins, deduplicated.
pub fn effective_origins(app: &applications::Model) -> Vec<String> {
    let mut out = app.web_origins.to_vec();
    if app.client_type == ClientType::Public {
        let localhost = app.allow_localhost_redirect;
        for origin in app
            .redirect_uris
            .iter()
            .filter_map(|uri| origin_of(uri, localhost))
        {
            if !out.contains(&origin) {
                out.push(origin);
            }
        }
    }
    out
}

/// Rewrites `app`'s `application_origins` rows to its current
/// [`effective_origins`]; only the difference is written.
pub async fn sync<C: ConnectionTrait>(db: &C, app: &applications::Model) -> Result<(), DbErr> {
    use application_origins::Column;
    let stored: BTreeSet<String> = application_origins::Entity::find()
        .filter(Column::TenantId.eq(app.tenant_id))
        .filter(Column::ApplicationId.eq(app.id))
        .all(db)
        .await?
        .into_iter()
        .map(|row| row.origin)
        .collect();
    let wanted: BTreeSet<String> = effective_origins(app).into_iter().collect();
    let gone: Vec<&String> = stored.difference(&wanted).collect();
    if !gone.is_empty() {
        application_origins::Entity::delete_many()
            .filter(Column::TenantId.eq(app.tenant_id))
            .filter(Column::ApplicationId.eq(app.id))
            .filter(Column::Origin.is_in(gone))
            .exec(db)
            .await?;
    }
    let new: Vec<_> = wanted
        .difference(&stored)
        .map(|origin| application_origins::ActiveModel {
            tenant_id: Set(app.tenant_id),
            origin: Set(origin.clone()),
            application_id: Set(app.id),
        })
        .collect();
    if !new.is_empty() {
        application_origins::Entity::insert_many(new)
            .exec_without_returning(db)
            .await?;
    }
    Ok(())
}
