//! Connecting (`DATABASE_URL`'s scheme picks the backend) and starting
//! transactions.
//!
//! SQLite is single-instance only and has no row locks: a write
//! transaction holds the whole database. Writers are serialized by
//! starting every transaction with [`begin`] — `BEGIN IMMEDIATE` on SQLite,
//! which takes the write lock up front. A deferred transaction (SQLite's
//! default) takes it only at its first write, and two that both read first
//! can deadlock: each holds a read snapshot the other's commit would
//! invalidate, so one fails with `SQLITE_BUSY` at once instead of waiting.
//! With the lock taken at `BEGIN`, a writer either has it or waits for it
//! in the busy handler ([`SQLITE_BUSY_TIMEOUT`]) before it read anything;
//! readers outside a transaction never wait (WAL). The pool keeps several
//! connections, so a transaction must not wait on a write through another
//! connection (`db` instead of its `txn`): that write would wait for the
//! transaction's own lock until the timeout.
//! `clippy.toml` disallows `TransactionTrait::begin` / `transaction` so
//! nothing starts a deferred transaction by accident.
//!
//! MySQL transactions run at `READ COMMITTED`, Postgres' default, instead of
//! InnoDB's `REPEATABLE READ`: the locking protocols (lock a row, then read
//! what is committed) assume that a plain read after a lock wait sees the
//! holder's commit, which a snapshot taken earlier in the transaction would
//! hide. The level is set per top-level transaction ([`Transactional`]):
//! MySQL refuses to change it inside one.

use std::time::Duration;

use sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DatabaseTransaction, DbBackend,
    DbErr, IsolationLevel, SqliteTransactionMode, TransactionOptions, TransactionTrait,
    sea_query::Expr,
    sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
};

use anyhow::Context;

/// How long a SQLite writer waits for another one to commit.
pub const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(10);

/// The backend `url` names by its scheme.
pub fn backend_of(url: &str) -> anyhow::Result<DbBackend> {
    let scheme = url.split_once(':').map(|(s, _)| s).unwrap_or_default();
    match scheme {
        "postgres" | "postgresql" => Ok(DbBackend::Postgres),
        "mysql" => Ok(DbBackend::MySql),
        "sqlite" => {
            // Every pooled connection would open its own empty database.
            if url.contains(":memory:") || url.contains("mode=memory") {
                anyhow::bail!("DATABASE_URL: an in-memory SQLite database is not supported");
            }
            Ok(DbBackend::Sqlite)
        }
        _ => anyhow::bail!(
            "DATABASE_URL: unsupported scheme `{scheme}` (use postgres://, mysql:// or sqlite://)"
        ),
    }
}

pub async fn connect(url: &str) -> anyhow::Result<DatabaseConnection> {
    let backend = backend_of(url)?;
    let mut opts = ConnectOptions::new(url);
    opts.max_connections(20)
        .connect_timeout(Duration::from_secs(10))
        .sqlx_logging(false);
    if backend == DbBackend::Sqlite {
        opts.map_sqlx_sqlite_opts(sqlite_options);
    }
    let conn = Database::connect(opts)
        .await
        .context("connecting to the database")?;
    if backend == DbBackend::MySql {
        super::mysql::check_server(&conn).await?;
    }
    Ok(conn)
}

/// WAL (readers never wait for the writer), foreign keys enforced, the
/// file created on first start, and writers queueing in the busy handler.
fn sqlite_options(opts: SqliteConnectOptions) -> SqliteConnectOptions {
    opts.create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(SQLITE_BUSY_TIMEOUT)
}

/// What [`begin`] starts from: a connection (a transaction) or a
/// transaction (a savepoint).
pub trait Transactional: TransactionTrait + ConnectionTrait {
    /// True inside a transaction, where [`begin`] makes a savepoint.
    fn nested(&self) -> bool;
}

impl Transactional for DatabaseConnection {
    fn nested(&self) -> bool {
        false
    }
}

impl Transactional for DatabaseTransaction {
    fn nested(&self) -> bool {
        true
    }
}

/// The isolation level a transaction on `backend` asks for (module docs);
/// `None` keeps the backend's default, or the enclosing transaction's.
fn isolation(backend: DbBackend, nested: bool) -> Option<IsolationLevel> {
    (backend == DbBackend::MySql && !nested).then_some(IsolationLevel::ReadCommitted)
}

/// Starts a transaction (a savepoint inside one): THE way to begin one.
/// `BEGIN IMMEDIATE` on SQLite, `READ COMMITTED` on MySQL, see the module
/// docs.
#[allow(clippy::disallowed_methods)]
pub async fn begin<C: Transactional>(conn: &C) -> Result<C::Transaction, DbErr> {
    conn.begin_with_options(TransactionOptions {
        sqlite_transaction_mode: Some(SqliteTransactionMode::Immediate),
        isolation_level: isolation(conn.get_database_backend(), conn.nested()),
        ..TransactionOptions::default()
    })
    .await
}

/// A transaction that only holds a lock row ([`super::locks`]) while the
/// work it guards runs in transactions of its own: a job's leader lock, and
/// the migration lock on MySQL (whose DDL commits implicitly, see
/// [`super::migrate`]). Deferred on SQLite, where it reads nothing (single
/// instance: `try_take` takes no row there): holding the write lock, it
/// would block the work it guards.
#[allow(clippy::disallowed_methods)]
pub async fn begin_guard(db: &DatabaseConnection) -> Result<DatabaseTransaction, DbErr> {
    db.begin_with_options(TransactionOptions {
        isolation_level: isolation(db.get_database_backend(), false),
        ..TransactionOptions::default()
    })
    .await
}

/// The current time inside a statement: `CURRENT_TIMESTAMP` where the
/// database stores timestamps as timestamps, the application's UTC clock on
/// SQLite — there they are text, and `CURRENT_TIMESTAMP`'s
/// `YYYY-MM-DD HH:MM:SS` doesn't compare with the RFC 3339 text the
/// application writes.
pub fn now(conn: &impl ConnectionTrait) -> Expr {
    match conn.get_database_backend() {
        DbBackend::Sqlite => Expr::val(chrono::Utc::now().fixed_offset()),
        _ => Expr::current_timestamp(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scheme_picks_the_backend() {
        for url in ["postgres://u@h/db", "postgresql://u@h/db"] {
            assert_eq!(backend_of(url).unwrap(), DbBackend::Postgres);
        }
        assert_eq!(
            backend_of("sqlite:///var/lib/oauth/oauth.db").unwrap(),
            DbBackend::Sqlite
        );
        assert_eq!(backend_of("sqlite://oauth.db").unwrap(), DbBackend::Sqlite);
        assert_eq!(backend_of("mysql://u@h/db").unwrap(), DbBackend::MySql);
    }

    #[test]
    fn only_top_level_mysql_transactions_set_the_isolation_level() {
        assert_eq!(
            isolation(DbBackend::MySql, false),
            Some(IsolationLevel::ReadCommitted)
        );
        assert_eq!(isolation(DbBackend::MySql, true), None);
        assert_eq!(isolation(DbBackend::Postgres, false), None);
        assert_eq!(isolation(DbBackend::Sqlite, false), None);
    }

    #[test]
    fn refuses_other_schemes_and_in_memory_sqlite() {
        for url in [
            "mariadb://u@h/db",
            "oauth.db",
            "",
            "sqlite::memory:",
            "sqlite://x.db?mode=memory",
        ] {
            assert!(backend_of(url).is_err(), "{url}");
        }
    }
}
