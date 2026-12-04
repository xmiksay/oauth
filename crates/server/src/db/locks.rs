//! Named locks: rows of the `locks` table (`migration::locks`), held
//! `FOR UPDATE` until the transaction that took them ends — released on
//! commit, rollback or a dropped connection, never leaked, and always on the
//! same connection as the work they guard. They replace Postgres advisory
//! locks, which no other backend has.
//!
//! A row is created the first time its name is used (insert, ignoring a
//! conflict) and never deleted. [`take`] waits for the holder (creating
//! the row in its own transaction: waiting on another's uncommitted insert
//! is waiting for that holder anyway); [`try_take`] skips (`SKIP LOCKED`)
//! and creates the row on its own, autocommitted, first — inside the
//! transaction, a holder's uncommitted insert would make every other try
//! wait for it instead of skipping. Use a name with one of the two only.
//!
//! On SQLite (single instance, writers serialized by `BEGIN IMMEDIATE`,
//! see [`super::backend`]) a write transaction already excludes every
//! other: [`take`] still creates and reads its row (inside the transaction,
//! which holds the write lock), [`try_take`] always succeeds without
//! touching the table — no other transaction can be holding the lock, and
//! a leader-only guard transaction ([`super::begin_guard`]) must not write.
//!
//! Names: fixed ones below, per-tenant ones from [`per_tenant`]. A lock
//! taken before any row lock of its transaction (all of them are, except
//! where noted at the caller) can't close a deadlock with the global row
//! lock order.

use anyhow::Context;
use entity::locks;
use sea_orm::{
    ActiveValue::Set, ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend,
    EntityTrait,
};
use uuid::Uuid;

use super::lock::{LockRows, RowLock};

/// Serializes migrations (and the startup reconciliation after them)
/// across replicas.
pub const MIGRATIONS: &str = "migrations";
/// Serializes `oauth bootstrap` runs.
pub const BOOTSTRAP: &str = "bootstrap";

/// `{prefix}:{tenant_id}`, e.g. `apply:<tenant id>`.
pub fn per_tenant(prefix: &str, tenant_id: Uuid) -> String {
    format!("{prefix}:{tenant_id}")
}

/// Holds lock `name` until the transaction ends, waiting while another
/// transaction holds it.
pub async fn take(conn: &impl ConnectionTrait, name: &str) -> anyhow::Result<()> {
    ensure_row(conn, name).await?;
    locks::Entity::find_by_id(name.to_owned())
        .lock_rows(conn.get_database_backend(), RowLock::Update)
        .one(conn)
        .await
        .with_context(|| format!("taking lock {name}"))?
        .with_context(|| format!("lock row {name} is missing"))?;
    Ok(())
}

/// [`take`] without waiting: `false` (and nothing held in `txn`) while
/// another transaction holds `name`. The row is created through `db`, not
/// `txn`. Always `true` on SQLite (module docs).
pub async fn try_take(
    db: &DatabaseConnection,
    txn: &DatabaseTransaction,
    name: &str,
) -> anyhow::Result<bool> {
    if txn.get_database_backend() == DbBackend::Sqlite {
        return Ok(true);
    }
    ensure_row(db, name).await?;
    let held = locks::Entity::find_by_id(name.to_owned())
        .lock_rows_skip_locked(txn.get_database_backend(), RowLock::Update)
        .one(txn)
        .await
        .with_context(|| format!("taking lock {name}"))?;
    Ok(held.is_some())
}

/// Creates the row unless it exists. Looked up first, so taking an existing
/// lock writes nothing (and never waits on an insert).
async fn ensure_row(conn: &impl ConnectionTrait, name: &str) -> anyhow::Result<()> {
    let exists = locks::Entity::find_by_id(name.to_owned())
        .one(conn)
        .await
        .with_context(|| format!("looking up lock {name}"))?
        .is_some();
    if !exists {
        locks::Entity::insert(locks::ActiveModel {
            name: Set(name.to_owned()),
        })
        .on_conflict_do_nothing_on([locks::Column::Name])
        .exec_without_returning(conn)
        .await
        .with_context(|| format!("creating lock {name}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_tenant_names_fit_the_column() {
        let name = per_tenant("group-nesting", Uuid::max());
        assert_eq!(name, "group-nesting:ffffffff-ffff-ffff-ffff-ffffffffffff");
        assert!(name.len() <= migration::locks::NAME_LEN as usize);
    }
}
