//! A fresh database per test, on the backend `TEST_BACKEND` names:
//! `postgres` (default) on the server `TEST_DATABASE_URL` points at, or in a
//! throwaway Postgres 17 container when it is empty; `sqlite` in a file
//! under `target/it-sqlite/`. Tests that can't apply to SQLite start with
//! [`require_postgres!`](crate::common::require_postgres).

use std::path::PathBuf;

use sea_orm::ConnectionTrait;
use testcontainers_modules::{
    postgres::Postgres,
    testcontainers::{ContainerAsync, ImageExt, runners::AsyncRunner},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Postgres,
    Sqlite,
}

/// The backend this run tests (`TEST_BACKEND`).
pub fn backend() -> Backend {
    match std::env::var("TEST_BACKEND").as_deref() {
        Err(_) | Ok("" | "postgres") => Backend::Postgres,
        Ok("sqlite") => Backend::Sqlite,
        Ok(other) => panic!("TEST_BACKEND: unknown backend `{other}` (postgres | sqlite)"),
    }
}

pub fn is_sqlite() -> bool {
    backend() == Backend::Sqlite
}

/// Ends the test early (passing) on SQLite, printing why it doesn't apply
/// there. THE one way to skip a test per backend.
macro_rules! require_postgres {
    ($reason:expr) => {
        if $crate::common::is_sqlite() {
            eprintln!("skipped on SQLite: {}", $reason);
            return;
        }
    };
}
pub(crate) use require_postgres;

/// A throwaway database. Keep it alive for the whole test: it is removed when
/// dropped.
pub struct TestDb {
    pub url: String,
    /// Name for a role a test creates ([`TestDb::login_role`]): roles are
    /// server-wide, so on a shared server it is unique and dropped with the database.
    role: String,
    _guard: Guard,
}

impl TestDb {
    /// Creates a LOGIN role without privileges beyond PUBLIC's and returns this
    /// database's URL connecting as it. Postgres only.
    pub async fn login_role(&self) -> String {
        assert_eq!(
            backend(),
            Backend::Postgres,
            "login roles are Postgres-only"
        );
        let admin = oauth_server::db::connect(&self.url)
            .await
            .expect("connect as admin");
        let role = &self.role;
        // Random: a role left by a killed run must not be a known login.
        let password = oauth_server::secret::random_token().expect("random password");
        admin
            .execute_unprepared(&format!(
                "CREATE ROLE \"{role}\" LOGIN PASSWORD '{password}'"
            ))
            .await
            .expect("create login role");
        admin.close().await.expect("close admin connection");
        let mut url = url::Url::parse(&self.url).expect("test database URL");
        url.set_username(role).expect("URL takes a username");
        url.set_password(Some(&password))
            .expect("URL takes a password");
        url.into()
    }
}

enum Guard {
    /// Held for its `Drop`, which stops the container.
    Container {
        _container: Box<ContainerAsync<Postgres>>,
    },
    Local {
        admin_url: String,
        name: String,
    },
    Sqlite {
        path: PathBuf,
    },
}

impl Drop for Guard {
    fn drop(&mut self) {
        match self {
            Guard::Container { .. } => {}
            Guard::Local { admin_url, name } => drop_local(admin_url.clone(), name),
            Guard::Sqlite { path } => {
                // The test's pool may still be open: unlinking is fine on
                // Unix, the file goes when its last connection closes.
                for suffix in ["", "-wal", "-shm"] {
                    let mut file = path.clone().into_os_string();
                    file.push(suffix);
                    let _ = std::fs::remove_file(file);
                }
            }
        }
    }
}

fn drop_local(admin_url: String, name: &str) {
    // Separate statements: DROP DATABASE can't run in the implicit
    // transaction of a multi-statement query.
    let sql = [
        format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"),
        format!("DROP ROLE IF EXISTS \"{name}\""),
    ];
    // Drop runs inside the test's runtime, which can't be blocked on: use a
    // fresh one on its own thread. FORCE ends the test's pooled connections.
    // Each statement on its own, so a failed database drop still drops the
    // role; leftovers are swept by `make test-db-clean`.
    let errors = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime for dropping the test database");
        rt.block_on(async {
            let admin = match oauth_server::db::connect(&admin_url).await {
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
        })
    })
    .join()
    .unwrap_or_else(|_| vec!["cleanup thread panicked".into()]);
    for e in errors {
        eprintln!("test database {name} cleanup: {e}");
    }
}

/// A fresh, empty database on the backend of this run ([`backend`]).
pub async fn start_db() -> TestDb {
    // Names the database (local / SQLite file) and the login role.
    let name = format!("oauth_it_{}", uuid::Uuid::now_v7().simple());
    if is_sqlite() {
        return sqlite_file(name);
    }
    match std::env::var("TEST_DATABASE_URL") {
        Ok(admin_url) if !admin_url.is_empty() => local_database(admin_url, name).await,
        _ => container(name).await,
    }
}

/// A fresh SQLite database whatever the run's backend (SQLite-specific
/// tests).
pub fn start_sqlite() -> TestDb {
    sqlite_file(format!("oauth_it_{}", uuid::Uuid::now_v7().simple()))
}

/// `target/it-sqlite/<name>.db` (created on first connect).
fn sqlite_file(name: String) -> TestDb {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("CARGO_TARGET_TMPDIR is target/tmp")
        .join("it-sqlite");
    std::fs::create_dir_all(&dir).expect("create target/it-sqlite");
    let path = dir.join(format!("{name}.db"));
    TestDb {
        url: format!("sqlite://{}", path.display()),
        role: name,
        _guard: Guard::Sqlite { path },
    }
}

async fn local_database(admin_url: String, name: String) -> TestDb {
    let url = create_database(&admin_url, &name).await;
    TestDb {
        url,
        role: name.clone(),
        _guard: Guard::Local { admin_url, name },
    }
}

async fn container(name: String) -> TestDb {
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
        _guard: Guard::Container {
            _container: Box::new(container),
        },
    }
}

/// Creates database `name` on the server `admin_url` reaches and returns its URL.
async fn create_database(admin_url: &str, name: &str) -> String {
    // Parsed before anything is created, so a bad URL leaks nothing.
    let mut url = url::Url::parse(admin_url).expect("database URL");
    assert!(
        url.has_host(),
        "TEST_DATABASE_URL must be a TCP URL (postgres://user@host:port/db)"
    );
    url.set_path(name);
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
