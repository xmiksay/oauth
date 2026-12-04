//! Test databases on MySQL 8. The admin connection goes through sea-orm
//! directly: `db::connect` refuses a database without the application's
//! collation, which the server's own `mysql` schema doesn't have.

use oauth_server::db::mysql::COLLATION;
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, Statement};
use testcontainers_modules::{
    mysql::Mysql,
    testcontainers::{ImageExt, runners::AsyncRunner},
};

use super::{Guard, TestDb, database_url};

/// The image the container fallback runs (CI and `make test-integration-mysql`
/// run the same).
const IMAGE_TAG: &str = "8.4";

pub(super) async fn container(name: String) -> TestDb {
    // MySQL 8.4's default sql_mode plus what the application requires
    // (`db::mysql`); the same as `make test-integration-mysql`'s server.
    let sql_mode = format!(
        "--sql-mode=ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,\
         ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION,{}",
        oauth_server::db::mysql::TRUNCATE
    );
    let container = Mysql::default()
        .with_tag(IMAGE_TAG)
        .with_cmd([sql_mode])
        .start()
        .await
        .expect("start mysql container (is Docker running?)");
    let port = container
        .get_host_port_ipv4(3306)
        .await
        .expect("mysql host port");
    let admin_url = format!("mysql://root@127.0.0.1:{port}/mysql");
    TestDb {
        url: create_database(&admin_url, &name).await,
        role: name,
        _guard: Guard::MySql {
            _container: Box::new(container),
        },
    }
}

async fn admin(admin_url: &str) -> DatabaseConnection {
    Database::connect(admin_url)
        .await
        .expect("connect to TEST_MYSQL_URL")
}

/// Creates database `name` (the application's collation) on the server
/// `admin_url` reaches and returns its URL.
pub(super) async fn create_database(admin_url: &str, name: &str) -> String {
    let url = database_url(admin_url, name);
    let admin = admin(admin_url).await;
    let version: String = admin
        .query_one_raw(Statement::from_string(
            admin.get_database_backend(),
            "SELECT VERSION() AS v",
        ))
        .await
        .expect("query server version")
        .expect("one row")
        .try_get("", "v")
        .expect("server version");
    assert!(
        version
            .split('.')
            .next()
            .and_then(|m| m.parse::<u32>().ok())
            >= Some(8),
        "TEST_MYSQL_URL: MySQL >= 8 required, got {version}"
    );
    admin
        .execute_unprepared(&format!(
            "CREATE DATABASE `{name}` CHARACTER SET utf8mb4 COLLATE {COLLATION}"
        ))
        .await
        .expect("create test database");
    let _ = admin.close().await;
    url.into()
}

/// The login [`login_user`] creates for database `name`: MySQL user names
/// have at most 32 characters, the tail of `name` is its random part.
fn user_of(name: &str) -> String {
    let tail = name.get(name.len().saturating_sub(30)..).unwrap_or(name);
    format!("it{tail}")
}

/// A user that may only read the database `db_url` names (no CREATE), and
/// the URL connecting as it.
pub(super) async fn login_user(db_url: &str, name: &str) -> String {
    let admin = admin(db_url).await;
    let user = user_of(name);
    // Random: a user left by a killed run must not be a known login.
    let password = oauth_server::secret::random_token().expect("random password");
    for sql in [
        format!("CREATE USER '{user}'@'%' IDENTIFIED BY '{password}'"),
        format!("GRANT SELECT ON `{name}`.* TO '{user}'@'%'"),
    ] {
        admin.execute_unprepared(&sql).await.expect("create login");
    }
    let _ = admin.close().await;
    let mut url = url::Url::parse(db_url).expect("test database URL");
    url.set_username(&user).expect("URL takes a username");
    url.set_password(Some(&password))
        .expect("URL takes a password");
    url.into()
}

/// Ends the test's connections to `name`, then drops it (and its login);
/// the errors.
pub(super) async fn drop_database(admin_url: &str, name: &str) -> Vec<String> {
    let admin = match Database::connect(admin_url).await {
        Ok(admin) => admin,
        Err(e) => return vec![e.to_string()],
    };
    let mut errors = Vec::new();
    // A pooled connection left inside a transaction would hold metadata
    // locks the DROP waits for.
    let sessions = admin
        .query_all_raw(Statement::from_string(
            admin.get_database_backend(),
            format!(
                "SELECT ID AS id FROM information_schema.PROCESSLIST \
                 WHERE DB = '{name}' AND ID <> CONNECTION_ID()"
            ),
        ))
        .await;
    match sessions {
        Ok(rows) => {
            for row in rows {
                let Ok(id) = row.try_get::<u64>("", "id") else {
                    continue;
                };
                // Already gone is fine.
                let _ = admin.execute_unprepared(&format!("KILL {id}")).await;
            }
        }
        Err(e) => errors.push(format!("listing sessions: {e}")),
    }
    for sql in [
        format!("DROP DATABASE IF EXISTS `{name}`"),
        format!("DROP USER IF EXISTS '{}'@'%'", user_of(name)),
    ] {
        if let Err(e) = admin.execute_unprepared(&sql).await {
            errors.push(format!("{sql}: {e}"));
        }
    }
    let _ = admin.close().await;
    errors
}
