//! "Insert unless a row with this key exists" with an exact answer on
//! every backend.
//!
//! Postgres and SQLite say it with `ON CONFLICT (key) DO NOTHING` and
//! report 0 rows when nothing was inserted. MySQL has no such clause:
//! sea-query's stand-in, `ON DUPLICATE KEY UPDATE pk = pk`, reports 1 row
//! either way (sqlx connects with `CLIENT_FOUND_ROWS`, so a matched row
//! counts), and its `IGNORE` would also swallow foreign-key and other
//! errors. There the row is inserted plainly and a duplicate on `key` is
//! recognised afterwards — a failed statement doesn't end a MySQL
//! transaction.

use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DbBackend, DbErr, EntityTrait,
    QueryFilter, sea_query::OnConflict,
};

use super::errors::violates_any_unique;

type Column<A> = <<A as ActiveModelTrait>::Entity as EntityTrait>::Column;

/// Inserts `row` unless a row with the same values in the unique `key`
/// columns exists; whether it was inserted. A conflict on another unique
/// key is an error, as with `ON CONFLICT (key)`.
pub async fn insert_absent<A>(
    conn: &impl ConnectionTrait,
    row: A,
    key: &[Column<A>],
) -> Result<bool, DbErr>
where
    A: ActiveModelTrait + Send,
{
    if conn.get_database_backend() != DbBackend::MySql {
        let inserted = A::Entity::insert(row)
            .on_conflict(
                OnConflict::columns(key.iter().copied())
                    .do_nothing()
                    .to_owned(),
            )
            .exec_without_returning(conn)
            .await?;
        return Ok(inserted > 0);
    }
    let mut same_key = Condition::all();
    for col in key {
        let Some(value) = row.get(*col).into_value() else {
            return Err(DbErr::Custom(format!(
                "insert_absent: key column {col:?} not set"
            )));
        };
        same_key = same_key.add(col.eq(value));
    }
    match A::Entity::insert(row).exec_without_returning(conn).await {
        Ok(inserted) => Ok(inserted > 0),
        Err(err) if violates_any_unique(&err) => {
            let existing = A::Entity::find().filter(same_key).one(conn).await?;
            match existing {
                Some(_) => Ok(false),
                None => Err(err),
            }
        }
        Err(err) => Err(err),
    }
}
