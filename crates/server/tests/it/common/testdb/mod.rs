//! A fresh database per test, on the backend `TEST_BACKEND` names:
//! `postgres` (default) on the server `TEST_DATABASE_URL` points at, or in a
//! throwaway Postgres 17 container when it is empty; `mysql` on the server
//! `TEST_MYSQL_URL` points at, or in a throwaway MySQL 8.4 container when it
//! is unset or empty; `sqlite` in a file under `target/it-sqlite/`. Tests
//! that can't apply to every backend start with
//! [`require_backend!`](crate::common::require_backend).

mod mysql;
mod postgres;

use std::path::PathBuf;

use testcontainers_modules::{
    mysql::Mysql, postgres::Postgres as PostgresImage, testcontainers::ContainerAsync,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Postgres,
    MySql,
    Sqlite,
}

/// The backend this run tests (`TEST_BACKEND`).
pub fn backend() -> Backend {
    match std::env::var("TEST_BACKEND").as_deref() {
        Err(_) | Ok("" | "postgres") => Backend::Postgres,
        Ok("mysql") => Backend::MySql,
        Ok("sqlite") => Backend::Sqlite,
        Ok(other) => panic!("TEST_BACKEND: unknown backend `{other}` (postgres | mysql | sqlite)"),
    }
}

pub fn is_sqlite() -> bool {
    backend() == Backend::Sqlite
}

pub fn is_mysql() -> bool {
    backend() == Backend::MySql
}

/// Ends the test early (passing) unless this run's backend is one of those
/// listed, printing why it doesn't apply: THE one way to skip a test per
/// backend. `require_backend!(Postgres | MySql, "reason")`.
macro_rules! require_backend {
    ($($backend:ident)|+, $reason:expr) => {
        let backend = $crate::common::testdb::backend();
        if !matches!(backend, $($crate::common::testdb::Backend::$backend)|+) {
            eprintln!("skipped on {backend:?}: {}", $reason);
            return;
        }
    };
}
pub(crate) use require_backend;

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
    /// Creates a login (Postgres: a role with PUBLIC's privileges; MySQL: a
    /// user that may only read this database) without the right to create
    /// tables and returns this database's URL connecting as it. Not SQLite.
    pub async fn login_role(&self) -> String {
        match backend() {
            Backend::Postgres => postgres::login_role(&self.url, &self.role).await,
            Backend::MySql => mysql::login_user(&self.url, &self.role).await,
            Backend::Sqlite => panic!("SQLite has no logins"),
        }
    }
}

enum Guard {
    /// Held for its `Drop`, which stops the container.
    Postgres {
        _container: Box<ContainerAsync<PostgresImage>>,
    },
    MySql {
        _container: Box<ContainerAsync<Mysql>>,
    },
    /// A database on a server the developer runs.
    Local {
        backend: Backend,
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
            Guard::Postgres { .. } | Guard::MySql { .. } => {}
            Guard::Local {
                backend,
                admin_url,
                name,
            } => drop_local(*backend, admin_url.clone(), name),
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

fn drop_local(backend: Backend, admin_url: String, name: &str) {
    let owned = name.to_owned();
    // Drop runs inside the test's runtime, which can't be blocked on: use a
    // fresh one on its own thread. Each statement on its own, so one failure
    // doesn't keep the rest from running; leftovers are swept by
    // `make test-db-clean`.
    let errors = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime for dropping the test database");
        rt.block_on(async {
            match backend {
                Backend::MySql => mysql::drop_database(&admin_url, &owned).await,
                _ => postgres::drop_database(&admin_url, &owned).await,
            }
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
    match backend() {
        Backend::Sqlite => sqlite_file(name),
        Backend::MySql => match std::env::var("TEST_MYSQL_URL") {
            Ok(admin_url) if !admin_url.is_empty() => {
                local_database(Backend::MySql, admin_url, name).await
            }
            _ => mysql::container(name).await,
        },
        Backend::Postgres => match std::env::var("TEST_DATABASE_URL") {
            Ok(admin_url) if !admin_url.is_empty() => {
                local_database(Backend::Postgres, admin_url, name).await
            }
            _ => postgres::container(name).await,
        },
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

async fn local_database(backend: Backend, admin_url: String, name: String) -> TestDb {
    let url = match backend {
        Backend::MySql => mysql::create_database(&admin_url, &name).await,
        _ => postgres::create_database(&admin_url, &name).await,
    };
    TestDb {
        url,
        role: name.clone(),
        _guard: Guard::Local {
            backend,
            admin_url,
            name,
        },
    }
}

/// `admin_url` with its path (the database) replaced by `name`.
fn database_url(admin_url: &str, name: &str) -> url::Url {
    let mut url = url::Url::parse(admin_url).expect("database URL");
    assert!(
        url.has_host(),
        "the test server URL must be a TCP URL (scheme://user@host:port/db)"
    );
    url.set_path(name);
    url
}
