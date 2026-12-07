//! Database connection and startup migrations; connecting and starting
//! transactions ([`backend`]), row locks ([`lock`]) and named locks
//! ([`locks`]).

pub mod backend;
pub mod errors;
mod insert;
pub mod lock;
pub mod locks;
pub mod mysql;

use std::collections::HashSet;

use anyhow::Context;
use migration::{
    IntoSchemaManagerConnection, Migrator, MigratorTrait, SchemaManager, seaql_migrations,
};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, EntityTrait,
    sea_query::{Asterisk, Query, SelectStatement},
};

use crate::{
    config::Config,
    cors,
    directory::{self, builtin_apps},
};

pub use backend::{Transactional, begin, begin_guard, connect, now};
pub use insert::insert_absent;

/// Applies pending migrations inside one transaction holding the
/// [`locks::MIGRATIONS`] lock (a row of the `locks` table, created first if
/// missing). The lock lives exactly as long as the transaction (released on
/// commit, rollback or dropped connection), so it can neither leak nor be
/// taken on a different pooled session than the DDL. The same transaction
/// then fills derived rows for data that predates them
/// ([`cors::origins::reconcile_all`]).
///
/// MySQL commits implicitly before and after every DDL statement, which
/// would release a lock taken in the migrating transaction at its first
/// `CREATE`. There a guard transaction of its own ([`begin_guard`]) holds
/// the lock until everything is committed; the migrations run outside any
/// transaction (a failed one leaves its finished statements behind) and
/// the work after them in a transaction of its own.
pub async fn migrate(db: &DatabaseConnection) -> anyhow::Result<()> {
    begin_migrated(db).await?.commit().await
}

/// The transaction [`begin_migrated`] leaves open for the startup work after
/// the migrations, and on MySQL the guard holding the migration lock.
struct Migrated {
    txn: DatabaseTransaction,
    guard: Option<DatabaseTransaction>,
}

impl Migrated {
    async fn commit(self) -> anyhow::Result<()> {
        self.txn.commit().await.context("committing migrations")?;
        if let Some(guard) = self.guard {
            guard
                .commit()
                .await
                .context("releasing the migration lock")?;
        }
        Ok(())
    }
}

/// [`migrate`], then the system tenant's slug
/// ([`directory::reconcile_system_slug`]: refuse a mismatch, or rename with
/// `SYSTEM_TENANT_RENAME=1`), the refusal of enabled tenants with a now
/// invalid slug or custom host, the `APEX_TENANT` adoption
/// ([`directory::adopt_apex_tenant`]) and [`builtin_apps::reconcile_all`] in the same
/// locked transaction, so replicas starting together never interleave
/// rewrites and nothing serves stale built-in redirect URIs once ready.
pub async fn migrate_and_reconcile(db: &DatabaseConnection, config: &Config) -> anyhow::Result<()> {
    let migrated = begin_migrated(db).await?;
    let txn = &migrated.txn;
    // Before the slug check and redirect URI rewrite: both see the new slug.
    directory::reconcile_system_slug(txn, config, directory::SlugVia::Startup).await?;
    let invalid = directory::invalid_enabled_slugs(txn, &config.system_tenant_slug).await?;
    if !invalid.is_empty() {
        anyhow::bail!(
            "enabled tenants with slugs that are no longer valid host names or are retired \
             system tenant slugs: {}. \
             Rename them (UPDATE tenants SET slug = '<new>' WHERE slug = '<old>') or \
             disable them (UPDATE tenants SET disabled = true WHERE slug = '<old>'), \
             then start again",
            invalid.join(", ")
        );
    }
    let invalid = directory::invalid_enabled_hosts(txn, &config.public_url).await?;
    if !invalid.is_empty() {
        anyhow::bail!(
            "enabled tenants whose custom host is now PUBLIC_URL's host or a name under it, \
             where requests reach another tenant: {}. \
             Disable them (UPDATE tenants SET disabled = true WHERE slug = '<slug>') \
             or restore PUBLIC_URL, then start again",
            invalid.join(", ")
        );
    }
    directory::adopt_apex_tenant(txn, config).await?;
    let changed = builtin_apps::reconcile_all(txn, config).await?;
    migrated.commit().await?;
    if changed > 0 {
        tracing::info!(changed, "rewrote built-in SPA redirect URIs");
    }
    Ok(())
}

/// Errors unless every migration of this binary is applied: `oauth apply`
/// writes the schema it was built for and must not migrate itself (a dry
/// run changes nothing), so on an older database it stops before any write
/// instead of failing halfway on a missing column.
pub async fn ensure_migrated<'c, C>(conn: &'c C) -> anyhow::Result<()>
where
    C: ConnectionTrait,
    &'c C: IntoSchemaManagerConnection<'c>,
{
    const HINT: &str = "run `oauth serve` or `oauth bootstrap` first to migrate it";
    let Some(applied) = applied_migrations(conn).await? else {
        anyhow::bail!("the database has no schema yet: {HINT}");
    };
    refuse_legacy(&applied)?;
    let pending = Migrator::migrations()
        .iter()
        .filter(|m| !applied.contains(m.name()))
        .count();
    if pending > 0 {
        anyhow::bail!("the database schema is {pending} migration(s) behind: {HINT}");
    }
    Ok(())
}

/// The recorded migration names, `None` without a `seaql_migrations` table.
async fn applied_migrations<'c, C>(conn: &'c C) -> anyhow::Result<Option<HashSet<String>>>
where
    C: ConnectionTrait,
    &'c C: IntoSchemaManagerConnection<'c>,
{
    let exists = SchemaManager::new(conn)
        .has_table("seaql_migrations")
        .await
        .context("checking the schema version")?;
    if !exists {
        return Ok(None);
    }
    let applied = seaql_migrations::Entity::find()
        .all(conn)
        .await
        .context("checking the schema version")?
        .into_iter()
        .map(|row| row.version)
        .collect();
    Ok(Some(applied))
}

/// A 0.3.0 (or older) database records the migrations the 0.4.0 baseline
/// replaced. It must be converted by hand first: migrating it would fail
/// with sea-orm's bare "migration file missing".
fn refuse_legacy(applied: &HashSet<String>) -> anyhow::Result<()> {
    if migration::LEGACY_MIGRATIONS
        .iter()
        .any(|name| applied.contains(*name))
    {
        anyhow::bail!(
            "the database still has the schema of oauth 0.3.0 or older (its \
             `seaql_migrations` lists the pre-0.4.0 migrations). Upgrade it to 0.3.0 \
             first if it is older, then convert it once with \
             docs/upgrade/0.4.0-postgres.sql — back up first and stop every replica; \
             the procedure is in docs/deploy.md (\"Upgrading to 0.4.0\")"
        );
    }
    Ok(())
}

/// `SELECT * FROM (inner) AS m`: a subquery reading the table its UPDATE /
/// DELETE writes must be a derived table on MySQL (error 1093); Postgres
/// and SQLite accept the same form.
pub fn materialized(inner: SelectStatement) -> SelectStatement {
    Query::select()
        .column(Asterisk)
        .from_subquery(inner, "m")
        .to_owned()
}

async fn begin_migrated(db: &DatabaseConnection) -> anyhow::Result<Migrated> {
    db.ping()
        .await
        .context("reaching the database for the migration transaction")?;
    // Before anything is created: a 0.3.0 database stays untouched.
    if let Some(applied) = applied_migrations(db).await? {
        refuse_legacy(&applied)?;
    }
    // The first DDL of migrating, so its failure reads like one.
    ensure_locks_table(db).await.context("running migrations")?;
    let migrated = if db.get_database_backend() == DbBackend::MySql {
        let guard = begin_guard(db)
            .await
            .context("starting migration lock transaction")?;
        locks::take(&guard, locks::MIGRATIONS)
            .await
            .context("acquiring migration lock")?;
        run_migrations(db).await?;
        let txn = begin(db).await.context("starting migration transaction")?;
        Migrated {
            txn,
            guard: Some(guard),
        }
    } else {
        let txn = begin(db).await.context("starting migration transaction")?;
        locks::take(&txn, locks::MIGRATIONS)
            .await
            .context("acquiring migration lock")?;
        run_migrations(&txn).await?;
        Migrated { txn, guard: None }
    };
    let origins = cors::origins::reconcile_all(&migrated.txn).await?;
    if origins > 0 {
        tracing::info!(apps = origins, "rewrote CORS origin index rows");
    }
    Ok(migrated)
}

/// Pending migrations, on `conn` holding (or guarded by) the migration lock.
async fn run_migrations<'c, C>(conn: &'c C) -> anyhow::Result<()>
where
    C: ConnectionTrait,
    &'c C: IntoSchemaManagerConnection<'c>,
{
    // Again under the lock: another replica may have migrated meanwhile.
    if let Some(applied) = applied_migrations(conn).await? {
        refuse_legacy(&applied)?;
    }
    Migrator::up(conn, None).await.context("running migrations")
}

/// Creates the `locks` table unless it exists — outside any migration: it
/// holds the migration lock itself. Replicas starting together may race on
/// the `CREATE TABLE IF NOT EXISTS` (Postgres can then report a duplicate
/// catalog row); the loser finds the table and carries on.
pub async fn ensure_locks_table(db: &DatabaseConnection) -> anyhow::Result<()> {
    let manager = SchemaManager::new(db);
    if let Err(err) = manager.create_table(migration::locks::create_table()).await {
        let exists = manager
            .has_table(migration::locks::TABLE)
            .await
            .context("checking for the locks table")?;
        if !exists {
            return Err(err).context("creating the locks table");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(names: &[&str]) -> HashSet<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn refuses_a_database_with_pre_baseline_migrations() {
        let err = refuse_legacy(&set(&["m20261013_000001_directory"])).unwrap_err();
        assert!(
            err.to_string().contains("docs/upgrade/0.4.0-postgres.sql"),
            "{err}"
        );
        assert!(refuse_legacy(&set(&migration::LEGACY_MIGRATIONS)).is_err());
    }

    #[test]
    fn accepts_a_baseline_or_empty_database() {
        assert!(refuse_legacy(&set(&[migration::BASELINE])).is_ok());
        assert!(refuse_legacy(&set(&[])).is_ok());
    }
}
