//! The `locks` table: one row per named lock (`oauth_server::db::locks`),
//! taken `FOR UPDATE` for the rest of a transaction. It replaced
//! Postgres advisory locks, which no other backend has.
//!
//! It is not created by a migration: the migration lock itself is a row in
//! it, so it must exist before any migration runs. The server creates it
//! (`CREATE TABLE IF NOT EXISTS`) before it takes that lock, the way the
//! migrator creates `seaql_migrations` itself.

use sea_orm_migration::prelude::*;

/// The table's name.
pub const TABLE: &str = "locks";

/// Longest lock name: `<prefix>:<uuid>` fits with room to spare.
pub const NAME_LEN: u32 = 128;

/// `CREATE TABLE IF NOT EXISTS locks (name varchar(128) PRIMARY KEY)`.
pub fn create_table() -> TableCreateStatement {
    Table::create()
        .table(TABLE)
        .if_not_exists()
        .col(
            ColumnDef::new("name")
                .string_len(NAME_LEN)
                .not_null()
                .primary_key(),
        )
        .to_owned()
}
