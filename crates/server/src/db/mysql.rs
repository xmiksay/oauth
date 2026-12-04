//! What a MySQL server must offer, checked once at connect.
//!
//! - MySQL 8.0 or newer (CHECK constraints, `SKIP LOCKED`); MariaDB speaks
//!   the protocol but differs in both, so it is refused.
//! - The database's default collation is `utf8mb4_0900_bin`: tables take
//!   it at creation, and it decides what the unique keys and every lookup by
//!   a string treat as equal. The server default (`utf8mb4_0900_ai_ci`)
//!   ignores case and accents, so `Client-A` would find `client-a`'s app
//!   and a slug or identifier URI could collide with its look-alikes;
//!   `utf8mb4_bin` pads trailing spaces. `utf8mb4_0900_bin` compares
//!   code points with no padding, as Postgres (deterministic collations)
//!   and SQLite do.
//! - `sql_mode` includes `TIME_TRUNCATE_FRACTIONAL`. Timestamp columns hold
//!   whole seconds on MySQL (the portable column type carries no
//!   precision), and MySQL rounds by default: a row written at
//!   `12:00:00.7` would be stamped `12:00:01`, in the future, so a message
//!   queued "now" would not be due until the next second and an expiry set
//!   to "now" would not have passed yet. Truncated, a stored time is never
//!   later than the moment it records.

use anyhow::{Context, bail};
use sea_orm::{
    ConnectionTrait, DatabaseConnection,
    sea_query::{Alias, Expr, ExprTrait, Func, Query},
};

/// The collation every table must be created with.
pub const COLLATION: &str = "utf8mb4_0900_bin";

/// The `sql_mode` flag the server must have set.
pub const TRUNCATE: &str = "TIME_TRUNCATE_FRACTIONAL";

pub async fn check_server(conn: &DatabaseConnection) -> anyhow::Result<()> {
    let version_query = Query::select()
        .expr_as(Func::cust("VERSION"), "v")
        .to_owned();
    let version: String = conn
        .query_one(&version_query)
        .await
        .context("reading the MySQL server version")?
        .context("no server version")?
        .try_get("", "v")
        .context("reading the MySQL server version")?;
    check_version(&version)?;

    let collation_query = Query::select()
        .column("DEFAULT_COLLATION_NAME")
        .from((Alias::new("information_schema"), Alias::new("SCHEMATA")))
        .and_where(Expr::col("SCHEMA_NAME").eq(Func::cust("DATABASE")))
        .to_owned();
    let collation: String = conn
        .query_one(&collation_query)
        .await
        .context("reading the database's collation")?
        .context("DATABASE_URL names no database")?
        .try_get("", "DEFAULT_COLLATION_NAME")
        .context("reading the database's collation")?;
    check_collation(&collation)?;

    // Probed by its effect rather than read from @@sql_mode: whether a
    // fraction of .9 is cut off when a time is stored.
    let datetime = |text: &str| Expr::val(text.to_owned()).cast_as(Alias::new("DATETIME"));
    let truncate_query = Query::select()
        .expr_as(
            datetime("2000-01-01 00:00:00.9").eq(datetime("2000-01-01 00:00:00")),
            "t",
        )
        .to_owned();
    let truncates: i64 = conn
        .query_one(&truncate_query)
        .await
        .context("probing the server's sql_mode")?
        .context("no sql_mode probe result")?
        .try_get("", "t")
        .context("probing the server's sql_mode")?;
    if truncates != 1 {
        bail!(
            "DATABASE_URL: the MySQL server's sql_mode lacks {TRUNCATE}: it would round \
             stored times up into the future; add it to the server's sql_mode \
             (docs/deploy.md, \"MySQL\")"
        );
    }
    Ok(())
}

fn check_version(version: &str) -> anyhow::Result<()> {
    let major = version
        .split('.')
        .next()
        .and_then(|m| m.parse::<u32>().ok())
        .unwrap_or_default();
    if version.to_ascii_lowercase().contains("mariadb") || major < 8 {
        bail!("DATABASE_URL: MySQL 8.0 or newer required, the server is {version}");
    }
    Ok(())
}

fn check_collation(collation: &str) -> anyhow::Result<()> {
    if collation != COLLATION {
        bail!(
            "DATABASE_URL: the database's default collation is {collation}, not {COLLATION}; \
             create it with `CREATE DATABASE <name> CHARACTER SET utf8mb4 COLLATE {COLLATION}` \
             (docs/deploy.md, \"MySQL\")"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mysql_8_and_newer_only() {
        for ok in ["8.0.36", "8.4.3", "9.1.0", "8.0.40-0ubuntu0.22.04.1"] {
            assert!(check_version(ok).is_ok(), "{ok}");
        }
        for bad in ["5.7.44", "10.11.6-MariaDB", "11.4.2-MariaDB-log", "", "x"] {
            assert!(check_version(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_binary_no_pad_collation() {
        assert!(check_collation("utf8mb4_0900_bin").is_ok());
        for bad in ["utf8mb4_0900_ai_ci", "utf8mb4_bin", "utf8mb3_general_ci"] {
            let err = check_collation(bad).unwrap_err().to_string();
            assert!(err.contains("CREATE DATABASE"), "{err}");
        }
    }
}
