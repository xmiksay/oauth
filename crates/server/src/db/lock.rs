//! Row locks (`SELECT … FOR …`): THE place that maps a lock strength onto
//! a backend. Every locking read goes through [`LockRows`] (or [`apply`]
//! for a bare sea-query `SELECT`), so a new backend only extends
//! [`RowLock::lock_type`].
//!
//! Postgres keeps all four strengths. The weak ones matter there: a
//! foreign-key check takes `FOR KEY SHARE` on the parent, which conflicts
//! with `FOR UPDATE` but not with `FOR NO KEY UPDATE`, so app writers lock
//! apps `NoKeyUpdate` and token requests lock them `KeyShare` without
//! blocking each other's inserts. MySQL has only shared / exclusive row
//! locks (`KeyShare` → share, `NoKeyUpdate` → update). SQLite has no row
//! locks at all: a write transaction holds the whole database.

use sea_orm::{
    DbBackend, QuerySelect,
    sea_query::{LockBehavior, LockType, SelectStatement},
};

/// A row lock strength, named after its Postgres clause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowLock {
    /// `FOR UPDATE`: the row is deleted or its key changes.
    Update,
    /// `FOR NO KEY UPDATE`: the row changes, its key doesn't.
    NoKeyUpdate,
    /// `FOR SHARE`: the row must not change.
    Share,
    /// `FOR KEY SHARE`: the row must not go away (what an FK check takes).
    KeyShare,
}

impl RowLock {
    /// The clause for `backend`; `None` where it has no row locks.
    pub fn lock_type(self, backend: DbBackend) -> Option<LockType> {
        match backend {
            DbBackend::Postgres => Some(match self {
                Self::Update => LockType::Update,
                Self::NoKeyUpdate => LockType::NoKeyUpdate,
                Self::Share => LockType::Share,
                Self::KeyShare => LockType::KeyShare,
            }),
            DbBackend::MySql => Some(match self {
                Self::Update | Self::NoKeyUpdate => LockType::Update,
                Self::Share | Self::KeyShare => LockType::Share,
            }),
            _ => None,
        }
    }
}

/// Adds the lock clause for `backend` to `stmt` (nothing where the backend
/// has no row locks). `SkipLocked` leaves out rows another transaction holds.
pub fn apply(
    stmt: &mut SelectStatement,
    backend: DbBackend,
    lock: RowLock,
    behavior: Option<LockBehavior>,
) {
    match (lock.lock_type(backend), behavior) {
        (Some(lock), Some(behavior)) => {
            stmt.lock_with_behavior(lock, behavior);
        }
        (Some(lock), None) => {
            stmt.lock(lock);
        }
        (None, _) => {}
    }
}

/// [`apply`] on sea-orm's selects: `.lock_rows(conn.get_database_backend(),
/// RowLock::KeyShare)`.
pub trait LockRows: Sized {
    fn lock_rows(self, backend: DbBackend, lock: RowLock) -> Self;
    fn lock_rows_skip_locked(self, backend: DbBackend, lock: RowLock) -> Self;
}

impl<T: QuerySelect> LockRows for T {
    fn lock_rows(mut self, backend: DbBackend, lock: RowLock) -> Self {
        apply(self.query(), backend, lock, None);
        self
    }

    fn lock_rows_skip_locked(mut self, backend: DbBackend, lock: RowLock) -> Self {
        apply(self.query(), backend, lock, Some(LockBehavior::SkipLocked));
        self
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::sea_query::{
        Expr, ExprTrait, MysqlQueryBuilder, PostgresQueryBuilder, Query, SqliteQueryBuilder,
    };

    use super::*;

    fn rendered(backend: DbBackend, lock: RowLock, skip: bool) -> String {
        let mut stmt = Query::select()
            .column("id")
            .from("t")
            .and_where(Expr::col("id").eq(1))
            .to_owned();
        apply(
            &mut stmt,
            backend,
            lock,
            skip.then_some(LockBehavior::SkipLocked),
        );
        match backend {
            DbBackend::Postgres => stmt.to_string(PostgresQueryBuilder),
            DbBackend::MySql => stmt.to_string(MysqlQueryBuilder),
            _ => stmt.to_string(SqliteQueryBuilder),
        }
    }

    fn ends_with(sql: &str, tail: &str) {
        assert!(sql.ends_with(tail), "{sql} should end with {tail}");
    }

    #[test]
    fn postgres_keeps_every_strength() {
        for (lock, clause) in [
            (RowLock::Update, "FOR UPDATE"),
            (RowLock::NoKeyUpdate, "FOR NO KEY UPDATE"),
            (RowLock::Share, "FOR SHARE"),
            (RowLock::KeyShare, "FOR KEY SHARE"),
        ] {
            ends_with(&rendered(DbBackend::Postgres, lock, false), clause);
        }
        ends_with(
            &rendered(DbBackend::Postgres, RowLock::Update, true),
            "FOR UPDATE SKIP LOCKED",
        );
    }

    #[test]
    fn mysql_maps_the_weak_strengths() {
        for (lock, clause) in [
            (RowLock::Update, "FOR UPDATE"),
            (RowLock::NoKeyUpdate, "FOR UPDATE"),
            (RowLock::Share, "LOCK IN SHARE MODE"),
            (RowLock::KeyShare, "LOCK IN SHARE MODE"),
        ] {
            ends_with(&rendered(DbBackend::MySql, lock, false), clause);
        }
    }

    #[test]
    fn sqlite_has_no_row_locks() {
        let sql = rendered(DbBackend::Sqlite, RowLock::Update, true);
        assert!(!sql.contains("FOR "), "{sql}");
    }
}
