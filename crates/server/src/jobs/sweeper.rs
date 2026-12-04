//! TTL sweeper: deletes expired login transactions, codes, sessions,
//! tokens, rate-limit buckets, outbox messages, email tokens, known
//! devices, WebAuthn challenges, Telegram link / sign-in codes, upstream
//! federation states and device authorizations (expired rows are already ignored by every reader;
//! this only bounds table growth), and audit events past their tenant's
//! `audit_retention_days`.

use anyhow::Context;
use sea_orm::{
    ConnectionTrait, DatabaseConnection,
    sea_query::{Expr, ExprTrait, Query},
};

use super::{SWEEPER_LOCK, try_lock};
use crate::audit;

/// Tables with an `expires_at` column, swept in this order.
const TABLES: [&str; 14] = [
    "login_transactions",
    "authorization_codes",
    "sessions",
    "refresh_tokens",
    "opaque_access_tokens",
    "rate_limit_buckets",
    "outbox",
    "email_tokens",
    "known_devices",
    "webauthn_challenges",
    "telegram_link_codes",
    "telegram_otps",
    "federation_states",
    "device_authorizations",
];

/// Rows deleted per table; `None` if another replica holds the lock.
pub async fn run_once(db: &DatabaseConnection) -> anyhow::Result<Option<Vec<(&'static str, u64)>>> {
    let txn = crate::db::begin(db)
        .await
        .context("starting sweep transaction")?;
    if !try_lock(db, &txn, SWEEPER_LOCK).await? {
        return Ok(None);
    }
    let mut report = Vec::with_capacity(TABLES.len() + 1);
    for table in TABLES {
        let delete = Query::delete()
            .from_table(table)
            .and_where(Expr::col("expires_at").lt(crate::db::now(&txn)))
            .to_owned();
        let result = txn
            .execute(&delete)
            .await
            .with_context(|| format!("sweeping {table}"))?;
        report.push((table, result.rows_affected()));
    }
    report.push(("audit_events", audit::sweep(&txn).await?));
    txn.commit().await.context("committing sweep")?;
    let total: u64 = report.iter().map(|(_, n)| n).sum();
    if total > 0 {
        tracing::info!(?report, "swept expired rows");
    }
    Ok(Some(report))
}
