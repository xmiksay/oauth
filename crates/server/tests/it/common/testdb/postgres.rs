//! Test databases on Postgres 17.

use sea_orm::ConnectionTrait;
use testcontainers_modules::{
    postgres::Postgres,
    testcontainers::{ImageExt, runners::AsyncRunner},
};

use super::{Guard, TestDb, database_url};

pub(super) async fn login_role(db_url: &str, role: &str) -> String {
    let admin = oauth_server::db::connect(db_url)
        .await
        .expect("connect as admin");
    // Random: a role left by a killed run must not be a known login.
    let password = oauth_server::secret::random_token().expect("random password");
    admin
        .execute_unprepared(&format!(
            "CREATE ROLE \"{role}\" LOGIN PASSWORD '{password}'"
        ))
        .await
        .expect("create login role");
    admin.close().await.expect("close admin connection");
    let mut url = url::Url::parse(db_url).expect("test database URL");
    url.set_username(role).expect("URL takes a username");
    url.set_password(Some(&password))
        .expect("URL takes a password");
    url.into()
}

pub(super) async fn container(name: String) -> TestDb {
    let container = Postgres::default()
        .with_tag("17-alpine")
        .start()
        .await
        .expect("start postgres container (is Docker running?)");
    let port = container
        .get_host_port_ipv4(5432)
        .await
        .expect("postgres host port");
    // The same fresh database as locally, so both modes test the same thing;
    // it goes away with the container.
    let admin_url = format!("postgres://postgres:postgres@127.0.0.1:{port}/postgres");
    TestDb {
        url: create_database(&admin_url, &name).await,
        role: name,
        _guard: Guard::Postgres {
            _container: Box::new(container),
        },
    }
}

/// Creates database `name` on the server `admin_url` reaches and returns its URL.
pub(super) async fn create_database(admin_url: &str, name: &str) -> String {
    // Parsed before anything is created, so a bad URL leaks nothing.
    let url = database_url(admin_url, name);
    let admin = oauth_server::db::connect(admin_url)
        .await
        .expect("connect to TEST_DATABASE_URL");
    let version = admin
        .query_one_raw(sea_orm::Statement::from_string(
            admin.get_database_backend(),
            "SELECT current_setting('server_version_num')::int AS v",
        ))
        .await
        .expect("query server version")
        .expect("one row")
        .try_get::<i32>("", "v")
        .expect("server_version_num");
    // CI runs Postgres 17 (and the builtin locale below needs it).
    assert!(
        version >= 170000,
        "TEST_DATABASE_URL: Postgres >= 17 required, got {version}"
    );
    // template0: nothing the developer added to template1 leaks in. Builtin
    // C.UTF-8 (explicit provider, whatever the cluster's default): byte-order
    // collation but Unicode case mapping, so lower() / ILIKE fold `Ž` as in
    // production, identically on every server; libc C, so any cluster's
    // template0 locale is compatible with UTF8.
    admin
        .execute_unprepared(&format!(
            "CREATE DATABASE \"{name}\" TEMPLATE template0 ENCODING 'UTF8' \
             LOCALE_PROVIDER builtin BUILTIN_LOCALE 'C.UTF-8' LC_COLLATE 'C' LC_CTYPE 'C'"
        ))
        .await
        .expect("create test database");
    // Created: the caller's guard owns it now, so don't panic past this point.
    let _ = admin.close().await;
    url.into()
}

/// Drops the database and the login role named `name`; the errors.
pub(super) async fn drop_database(admin_url: &str, name: &str) -> Vec<String> {
    // Separate statements: DROP DATABASE can't run in the implicit
    // transaction of a multi-statement query. FORCE ends the test's pooled
    // connections.
    let sql = [
        format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"),
        format!("DROP ROLE IF EXISTS \"{name}\""),
    ];
    let admin = match oauth_server::db::connect(admin_url).await {
        Ok(admin) => admin,
        Err(e) => return vec![e.to_string()],
    };
    let mut errors = Vec::new();
    for sql in &sql {
        if let Err(e) = admin.execute_unprepared(sql).await {
            errors.push(format!("{sql}: {e}"));
        }
    }
    let _ = admin.close().await;
    errors
}
