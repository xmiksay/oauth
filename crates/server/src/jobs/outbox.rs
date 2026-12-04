//! Outbox delivery, claim-then-send, per channel ([`Courier`]): a short
//! transaction leases a batch of due messages of one channel (`attempts + 1`, `next_attempt_at = now + LEASE`),
//! then each is sent outside any transaction and its outcome recorded with
//! its own statement — sent (body dropped), retry after backoff
//! (`mail::outbox::next_attempt`) or dead (body dropped). A crash or
//! shutdown mid-batch leaves the unfinished rows leased: they are retried
//! once the lease runs out, never lost and never resent in a loop.
//!
//! The lease is the run's only claim on a row: a run never starts a send
//! that could outlast it, skips rows whose lease was taken over, and
//! records an outcome only while the row is still as it claimed it (same
//! `attempts` and `next_attempt_at`), so a run that lost its lease can't
//! overwrite the newer holder's state.
//!
//! Logs name the message id, kind and error kind only — never the
//! recipient, body or a token.

use std::{future::Future, time::Duration as StdDuration};

use anyhow::Context;
use chrono::{DateTime, Duration, FixedOffset};
use entity::{enums::Channel, outbox, tenants};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, QuerySelect, TransactionTrait,
    sea_query::{Condition, Expr, ExprTrait},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::try_lock;
use crate::{
    config::Config,
    db::lock::{LockRows, RowLock},
    keys::wrap,
    mail::{Email, MailError, Mailer, outbox::next_attempt},
};

const LEASE_SECS: i64 = 600;
/// Slack for clock skew between replicas: no send starts this close to the
/// end of the lease (on top of the send's own budget).
const MARGIN_SECS: i64 = 30;
/// How long a claimed message is reserved for the run that claimed it.
pub const LEASE: Duration = Duration::seconds(LEASE_SECS);

/// How one channel's runs claim and send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Leader lock of the channel's runs. One per channel: the channels run
    /// side by side (back-channel on its own task), and a shared lock would
    /// make overlapping claims skip their tick.
    pub lock: &'static str,
    /// Messages leased per run.
    pub batch: u64,
    /// Upper bound of one delivery (lettre's SMTP timeout is per command;
    /// back-channel POSTs have a 10 s client timeout).
    pub send_secs: i64,
}

pub const fn policy(channel: Channel) -> Policy {
    match channel {
        Channel::Email => Policy {
            lock: "outbox:email",
            batch: 8,
            send_secs: 60,
        },
        Channel::Telegram => Policy {
            lock: "outbox:telegram",
            batch: 8,
            send_secs: 60,
        },
        Channel::Backchannel => Policy {
            lock: "outbox:backchannel",
            batch: 32,
            send_secs: 15,
        },
    }
}

/// A whole batch of worst-case sends (plus the margin) must fit in its
/// lease, or another replica could re-claim messages still being sent.
const fn fits_lease(p: Policy) -> bool {
    p.batch as i64 * p.send_secs + MARGIN_SECS < LEASE_SECS
}
const _: () = assert!(fits_lease(policy(Channel::Email)));
const _: () = assert!(fits_lease(policy(Channel::Telegram)));
const _: () = assert!(fits_lease(policy(Channel::Backchannel)));

/// The job's "now", read at every step (tests move it).
pub type Clock<'a> = &'a (dyn Fn() -> DateTime<FixedOffset> + Sync);

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub sent: u32,
    pub retrying: u32,
    pub dead: u32,
}

/// Delivers the outbox rows of one channel.
pub trait Courier: Send + Sync {
    const CHANNEL: Channel;

    /// One delivery attempt of `row` (the tenants of the batch are loaded).
    fn deliver(
        &self,
        db: &DatabaseConnection,
        config: &Config,
        row: &outbox::Model,
        tenants: &[tenants::Model],
    ) -> impl Future<Output = Result<(), MailError>> + Send;
}

impl<M: Mailer> Courier for M {
    const CHANNEL: Channel = Channel::Email;

    async fn deliver(
        &self,
        _db: &DatabaseConnection,
        config: &Config,
        row: &outbox::Model,
        tenants: &[tenants::Model],
    ) -> Result<(), MailError> {
        let email = email_of(config, row, tenants)?;
        send_bounded(self, &email).await
    }
}

/// Leases up to the channel's batch of due messages; `None` if another
/// replica holds the channel's lock. Each claim counts as an attempt.
pub async fn claim(
    db: &DatabaseConnection,
    now: DateTime<FixedOffset>,
    channel: Channel,
) -> anyhow::Result<Option<Vec<outbox::Model>>> {
    let policy = policy(channel);
    let txn = db.begin().await.context("starting outbox claim")?;
    if !try_lock(db, &txn, policy.lock).await? {
        return Ok(None);
    }
    use outbox::Column;
    // Locked first (skipping rows a straggling run of an older leader still
    // holds), then leased: the claim is the UPDATE of exactly these rows.
    let ids: Vec<uuid::Uuid> = outbox::Entity::find()
        .select_only()
        .column(Column::Id)
        .filter(Column::Channel.eq(channel))
        .filter(Column::SentAt.is_null())
        .filter(Column::DeadAt.is_null())
        .filter(Column::NextAttemptAt.lte(now))
        .filter(Column::ExpiresAt.gt(now))
        .order_by_asc(Column::NextAttemptAt)
        .limit(policy.batch)
        .lock_rows_skip_locked(txn.get_database_backend(), RowLock::Update)
        .into_tuple()
        .all(&txn)
        .await
        .context("claiming outbox messages")?;

    outbox::Entity::update_many()
        .col_expr(Column::Attempts, Expr::col(Column::Attempts).add(1))
        .col_expr(Column::NextAttemptAt, Expr::val(now + LEASE))
        .filter(Column::Id.is_in(ids.iter().copied()))
        .exec(&txn)
        .await
        .context("leasing outbox messages")?;
    let rows = outbox::Entity::find()
        .filter(Column::Id.is_in(ids))
        .order_by_asc(Column::Id)
        .all(&txn)
        .await
        .context("reading claimed outbox messages")?;
    txn.commit().await.context("committing outbox claim")?;
    Ok(Some(rows))
}

/// The row's sealed body; a body that can't be opened never will be.
pub fn open_body(config: &Config, row: &outbox::Model) -> Result<Zeroizing<String>, MailError> {
    let sealed = row.body_enc.as_deref().ok_or(MailError::Permanent)?;
    let body = wrap::open(
        &config.master_key,
        &wrap::outbox_aad(row.tenant_id, row.id),
        sealed,
    )
    .map_err(|_| MailError::Permanent)?;
    String::from_utf8(body.to_vec())
        .map(Zeroizing::new)
        .map_err(|_| MailError::Permanent)
}

fn email_of(
    config: &Config,
    row: &outbox::Model,
    tenants: &[tenants::Model],
) -> Result<Email, MailError> {
    let tenant = tenants
        .iter()
        .find(|t| t.id == row.tenant_id)
        .ok_or(MailError::Permanent)?;
    // Header text with control characters would make lettre panic; such a
    // message can never be sent.
    if (tenant.display_name.chars().chain(row.subject.chars())).any(char::is_control) {
        return Err(MailError::Permanent);
    }
    Ok(Email {
        from_name: tenant.display_name.clone(),
        to: row.recipient.clone(),
        subject: row.subject.clone(),
        body: open_body(config, row)?,
    })
}

/// Sends one message, giving up (transient) after the email budget.
pub async fn send_bounded<M: Mailer>(mailer: &M, email: &Email) -> Result<(), MailError> {
    bounded(Channel::Email, mailer.send(email)).await
}

/// Any delivery future, given up (transient) after its channel's budget.
async fn bounded(
    channel: Channel,
    send: impl Future<Output = Result<(), MailError>>,
) -> Result<(), MailError> {
    let budget = StdDuration::from_secs(policy(channel).send_secs.unsigned_abs());
    tokio::time::timeout(budget, send)
        .await
        .unwrap_or(Err(MailError::Transient))
}

/// The claimed row, still exactly as this run leased it.
fn ours(row: &outbox::Model) -> Condition {
    Condition::all()
        .add(outbox::Column::Id.eq(row.id))
        .add(outbox::Column::Attempts.eq(row.attempts))
        .add(outbox::Column::NextAttemptAt.eq(row.next_attempt_at))
        .add(outbox::Column::SentAt.is_null())
        .add(outbox::Column::DeadAt.is_null())
}

async fn still_ours(db: &DatabaseConnection, row: &outbox::Model) -> anyhow::Result<bool> {
    let n = outbox::Entity::find()
        .filter(ours(row))
        .count(db)
        .await
        .context("checking outbox lease")?;
    Ok(n == 1)
}

/// Records an outcome only while this run still holds the lease; `false`
/// when it was lost (nothing written).
async fn record(
    db: &DatabaseConnection,
    row: &outbox::Model,
    update: outbox::ActiveModel,
) -> anyhow::Result<bool> {
    let result = outbox::Entity::update_many()
        .set(update)
        .filter(ours(row))
        .exec(db)
        .await
        .context("recording outbox delivery")?;
    Ok(result.rows_affected == 1)
}

/// Hands rows this run claimed but never tried back: due at `now`, the
/// claim's attempt undone — so a restart doesn't hold mail for a lease.
async fn release(
    db: &DatabaseConnection,
    rows: impl Iterator<Item = outbox::Model>,
    now: DateTime<FixedOffset>,
) -> anyhow::Result<()> {
    for row in rows {
        outbox::Entity::update_many()
            .col_expr(
                outbox::Column::Attempts,
                Expr::col(outbox::Column::Attempts).sub(1),
            )
            .col_expr(outbox::Column::NextAttemptAt, Expr::value(now))
            .filter(ours(&row))
            .exec(db)
            .await
            .context("releasing an untried outbox message")?;
    }
    Ok(())
}

/// Claims one batch of `courier`'s channel and delivers it; `None` if
/// another replica holds the lock. Stops once `shutdown` fires or a send
/// could outlast the lease, releasing the rows it didn't get to.
pub async fn run_once<C: Courier>(
    db: &DatabaseConnection,
    config: &Config,
    courier: &C,
    clock: Clock<'_>,
    shutdown: &CancellationToken,
) -> anyhow::Result<Option<Report>> {
    let Some(claimed) = claim(db, clock(), C::CHANNEL).await? else {
        return Ok(None);
    };
    let tenant_ids: Vec<_> = claimed.iter().map(|m| m.tenant_id).collect();
    let tenants = tenants::Entity::find()
        .filter(tenants::Column::Id.is_in(tenant_ids))
        .all(db)
        .await
        .context("loading outbox tenants")?;
    let mut report = Report::default();
    let mut rows = claimed.into_iter();
    while let Some(row) = rows.next() {
        // The claimed `next_attempt_at` is where our lease ends.
        let deadline =
            row.next_attempt_at - Duration::seconds(policy(C::CHANNEL).send_secs + MARGIN_SECS);
        if shutdown.is_cancelled() || clock() >= deadline {
            release(db, std::iter::once(row).chain(rows), clock()).await?;
            break;
        }
        if !still_ours(db, &row).await? {
            tracing::warn!(message_id = %row.id, "outbox lease taken over; skipping");
            continue;
        }
        let result = bounded(C::CHANNEL, courier.deliver(db, config, &row, &tenants)).await;
        let now = clock();
        let mut update = outbox::ActiveModel::default();
        let outcome = match result {
            Ok(()) => {
                update.sent_at = sea_orm::Set(Some(now));
                update.body_enc = sea_orm::Set(None);
                update.last_error = sea_orm::Set(None);
                &mut report.sent
            }
            Err(err) => {
                let retry = (err == MailError::Transient)
                    .then(|| next_attempt(row.attempts, now))
                    .flatten();
                update.last_error = sea_orm::Set(Some(err.kind().to_owned()));
                tracing::warn!(
                    message_id = %row.id, kind = row.kind, error = err.kind(),
                    attempts = row.attempts, dead = retry.is_none(),
                    "outbox delivery failed"
                );
                match retry {
                    Some(at) => {
                        update.next_attempt_at = sea_orm::Set(at);
                        &mut report.retrying
                    }
                    None => {
                        update.dead_at = sea_orm::Set(Some(now));
                        update.body_enc = sea_orm::Set(None);
                        &mut report.dead
                    }
                }
            }
        };
        if record(db, &row, update).await? {
            *outcome += 1;
        } else {
            tracing::warn!(message_id = %row.id, "outbox lease lost before recording");
        }
    }
    Ok(Some(report))
}

#[cfg(test)]
mod tests {
    use sea_orm::Iterable;

    use super::*;
    use crate::jobs::{ROTATION_LOCK, SECRET_EXPIRY_LOCK, SWEEPER_LOCK};

    struct Hang;

    impl Mailer for Hang {
        async fn send(&self, _: &Email) -> Result<(), MailError> {
            std::future::pending().await
        }
    }

    #[test]
    fn every_channel_has_its_own_lock() {
        let mut keys: Vec<&str> = Channel::iter().map(|c| policy(c).lock).collect();
        keys.extend([SWEEPER_LOCK, ROTATION_LOCK, SECRET_EXPIRY_LOCK]);
        let n = keys.len();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), n, "lock keys collide");
    }

    // Paused clock: the 60 s timeout elapses instantly.
    #[tokio::test(start_paused = true)]
    async fn a_hanging_send_times_out_as_transient() {
        let email = Email {
            from_name: "T".into(),
            to: "a@b.c".into(),
            subject: "s".into(),
            body: Zeroizing::new(String::new()),
        };
        // The outer bound only turns a missing inner timeout into a failure
        // instead of a hang.
        let outcome =
            tokio::time::timeout(StdDuration::from_secs(120), send_bounded(&Hang, &email)).await;
        assert_eq!(outcome, Ok(Err(MailError::Transient)));
    }
}
