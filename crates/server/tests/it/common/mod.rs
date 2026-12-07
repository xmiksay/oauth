//! Shared helpers for integration tests.

pub mod authenticator;
pub mod backchannel;
pub mod browser;
pub mod cors;
pub mod device;
pub mod federation;
pub mod flow;
pub mod github;
pub mod groups;
pub mod keys;
pub mod mail;
pub mod mgmt;
pub mod mrrt;
pub mod nesting;
pub mod passkeys;
pub mod realm;
pub mod rows;
pub mod seed;
pub mod telegram;
pub mod tenant_users;
pub mod testdb;
pub mod upstream;

pub(crate) use testdb::require_backend;
pub use testdb::{Backend, TestDb, backend, is_mysql, is_sqlite, start_db, start_sqlite};

use std::{collections::HashMap, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderValue, Request, StatusCode, header},
};
use oauth_server::{config::Config, db};
use sea_orm::DatabaseConnection;
use tower::ServiceExt;

pub async fn get(app: &Router, uri: &str) -> (StatusCode, String) {
    let mut req = Request::get(uri).body(Body::empty()).expect("request");
    default_host(&mut req);
    let resp = app.clone().oneshot(req).await.expect("infallible router");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// The current time at the precision this run's backend stores: whole
/// seconds on MySQL (`db::mysql`), microseconds elsewhere — a clock for
/// tests that compare stored times exactly.
pub fn stored_now() -> chrono::DateTime<chrono::FixedOffset> {
    use chrono::SubsecRound;
    let digits = if is_mysql() { 0 } else { 6 };
    chrono::Utc::now().fixed_offset().trunc_subsecs(digits)
}

pub fn no_web_dist() -> &'static Path {
    Path::new("/nonexistent/web/dist")
}

/// Another "replica" mid-migration: a transaction holding the migration
/// lock (creating the `locks` table first, as `db::migrate` does). Commit
/// or roll it back to release the lock.
pub async fn hold_migration_lock(conn: &DatabaseConnection) -> sea_orm::DatabaseTransaction {
    db::ensure_locks_table(conn).await.expect("locks table");
    let holder = db::begin(conn).await.expect("begin");
    db::locks::take(&holder, db::locks::MIGRATIONS)
        .await
        .expect("migration lock");
    holder
}

pub const PUBLIC_URL: &str = "https://id.example.test";
/// Host and origin (= issuer) of the fixture tenant `contoso`.
pub const HOST: &str = "contoso.id.example.test";
pub const ORIGIN: &str = "https://contoso.id.example.test";

/// Absolute URL of `path` on tenant `slug`'s host.
pub fn at(slug: &str, path: &str) -> String {
    format!("https://{slug}.id.example.test{path}")
}

/// A request with neither an absolute URI nor a `Host` goes to [`HOST`],
/// as a browser on the fixture tenant's pages would send it.
pub fn default_host(req: &mut Request<Body>) {
    if req.uri().authority().is_none() && !req.headers().contains_key(header::HOST) {
        req.headers_mut()
            .insert(header::HOST, HeaderValue::from_static(HOST));
    }
}

/// Config pointing at `db_url` with a fixed master key and `public_url`
/// (normally [`PUBLIC_URL`]); `Err` when the config is rejected.
pub fn try_config(db_url: &str, public_url: &str) -> anyhow::Result<Config> {
    config_with(db_url, public_url, &[])
}

/// [`try_config`] plus `extra` variables.
pub fn config_with(
    db_url: &str,
    public_url: &str,
    extra: &[(&'static str, &str)],
) -> anyhow::Result<Config> {
    let mut env = HashMap::from([
        ("DATABASE_URL", db_url.to_owned()),
        ("PUBLIC_URL", public_url.to_owned()),
        // 32 bytes of 0x2a.
        (
            "OAUTH_MASTER_KEY",
            "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=".to_owned(),
        ),
    ]);
    env.extend(extra.iter().map(|(k, v)| (*k, (*v).to_owned())));
    Config::from_lookup(|k| env.get(k).cloned())
}

/// SMTP settings for email-enabled fixtures (nothing listens there: tests
/// deliver through a capturing mailer).
pub const SMTP_ENV: [(&str, &str); 2] = [
    ("SMTP_URL", "smtp://127.0.0.1:1"),
    ("SMTP_FROM", "noreply@id.example.test"),
];

pub fn test_config(db_url: &str, public_url: &str) -> Config {
    try_config(db_url, public_url).expect("test config")
}

/// A fresh database ([`start_db`]), migrated, plus a config pointing at it.
pub async fn migrated_db() -> (TestDb, DatabaseConnection, Config) {
    migrated_db_with(&[]).await
}

pub async fn migrated_db_with(
    extra: &[(&'static str, &str)],
) -> (TestDb, DatabaseConnection, Config) {
    migrated(start_db().await, extra).await
}

/// `pg` migrated, plus a config pointing at it.
pub async fn migrated(
    pg: TestDb,
    extra: &[(&'static str, &str)],
) -> (TestDb, DatabaseConnection, Config) {
    let conn = oauth_server::db::connect(&pg.url).await.expect("connect");
    oauth_server::db::migrate(&conn).await.expect("migrate");
    let config = config_with(&pg.url, PUBLIC_URL, extra).expect("test config");
    (pg, conn, config)
}
