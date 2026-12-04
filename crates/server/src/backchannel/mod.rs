//! OpenID Connect Back-Channel Logout 1.0 (OP side).
//!
//! Every user-token issuance records its client in `session_clients`
//! ([`record_client`]). When sessions end — RP-initiated logout, a device
//! signed out in My Account, "sign out everywhere", an admin revoking a
//! user's sessions, password changes / resets, disabling or deleting a
//! user, a new sign-in replacing the browser's session — [`queue`] (called BEFORE the sessions
//! are deleted, on the same transaction) puts one `backchannel` outbox row
//! per (session, client with a `backchannel_logout_uri`). `deliver` signs a
//! fresh logout token per attempt and POSTs it. Sessions that simply expire
//! notify nobody.

pub mod deliver;
pub mod token;

use anyhow::Context;
use chrono::Duration;
use entity::{applications, enums::Channel, session_clients, sessions, users};
use sea_orm::{
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    sea_query::{Condition, Expr, ExprTrait, Query},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    db::lock::{LockRows, RowLock},
    mail::{
        outbox::{self, NewMessage},
        templates::Rendered,
    },
};

/// `outbox.kind` of logout token deliveries.
pub const KIND: &str = "backchannel_logout";
/// Undelivered after this long, a notification is dropped (the RP's own
/// session has long been due for re-validation by then).
const TTL_HOURS: i64 = 24;

/// What the outbox row carries (sealed like every outbox body).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payload {
    pub sid: Uuid,
    pub sub: Uuid,
}

/// Which sessions are about to end.
#[derive(Clone, Copy, Debug)]
pub enum Ended {
    Session(Uuid),
    /// Every session of the user except `keep`.
    User {
        user_id: Uuid,
        keep: Option<Uuid>,
    },
}

/// The first lock of anything that then locks one of the user's sessions or
/// inserts rows referencing the user (their FK takes this same key lock, but
/// too late): the user row `FOR KEY SHARE`. Admin revocation / disabling /
/// deletion / password resets hold it `FOR UPDATE` while they lock the
/// sessions, so taking a session first deadlocks against them. Global order:
/// IdP → user → application → consent / session → tokens ([`lock_apps`]).
/// Its own statement: the order of row locks
/// within one statement isn't guaranteed.
///
/// Returns the user's state as read under the lock: a disable or deletion
/// that committed while this waited is seen here (read committed), so
/// anything issuing for the user must refuse unless it is
/// [`UserLock::Active`] — a `disabled` read before the lock is stale.
pub async fn lock_user(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    user_id: Uuid,
) -> anyhow::Result<UserLock> {
    let disabled: Option<bool> = users::Entity::find()
        .select_only()
        .column(users::Column::Disabled)
        .filter(users::Column::TenantId.eq(tenant_id))
        .filter(users::Column::Id.eq(user_id))
        .lock_rows(conn.get_database_backend(), RowLock::KeyShare)
        .into_tuple()
        .one(conn)
        .await
        .context("locking the user")?;
    Ok(disabled.map_or(UserLock::Gone, UserLock::from_disabled))
}

/// The applications a token request issues for — its client and resource
/// — locked `FOR KEY SHARE` right after [`lock_user`] and before any
/// consent, session-client, code, device request or token row. Those rows
/// reference the app: deleting it (`FOR UPDATE`, then cascading to them)
/// would otherwise meet the request's later FK check in the opposite
/// order, and an insert that conflicts with an existing `session_clients`
/// row (`ON CONFLICT DO NOTHING`, a refresh's normal case) runs no FK
/// check at all, so only an explicit lock puts the app before them. Global
/// order: IdP → user → application → consent / session → tokens. In id
/// order, one statement each (the order of row locks within one statement
/// isn't guaranteed). Returns whether every app still exists.
pub async fn lock_apps(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    ids: &[Uuid],
) -> anyhow::Result<bool> {
    for id in lock_order(ids) {
        let row: Option<Uuid> = applications::Entity::find()
            .select_only()
            .column(applications::Column::Id)
            .filter(applications::Column::TenantId.eq(tenant_id))
            .filter(applications::Column::Id.eq(id))
            .lock_rows(conn.get_database_backend(), RowLock::KeyShare)
            .into_tuple()
            .one(conn)
            .await
            .context("locking the application")?;
        if row.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

fn lock_order(ids: &[Uuid]) -> Vec<Uuid> {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// What [`lock_user`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserLock {
    Active,
    Disabled,
    /// Deleted (or never existed in the tenant).
    Gone,
}

impl UserLock {
    fn from_disabled(disabled: bool) -> Self {
        if disabled {
            Self::Disabled
        } else {
            Self::Active
        }
    }

    pub fn is_active(self) -> bool {
        self == Self::Active
    }
}

/// Remembers that `application_id` obtained tokens in `session_id` and
/// returns whether the session still exists (`false`: nothing recorded,
/// e.g. a refresh after the session ended).
///
/// Lock order, held to the end of the caller's transaction: the user row
/// `FOR KEY SHARE`, then the session `FOR KEY SHARE`, then (the caller) the
/// tokens. It is the one order every path takes: admin revocation / disable
/// / password reset lock the user `FOR UPDATE` and then the sessions
/// ([`queue`]), logout locks the session then its tokens, and token inserts
/// would otherwise take the user's key lock (FK) only after the session's —
/// a cycle with the admin paths. So a logout or revocation racing the
/// caller either waits for it (and then notifies this client and revokes the
/// tokens it issued) or ends first (the locked read then skips the deleted
/// session: nothing is inserted, no FK violation). Call it BEFORE inserting
/// tokens bound to the session. A user disabled or deleted meanwhile counts
/// as an ended session (`false`).
pub async fn record_client(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
    application_id: Uuid,
) -> anyhow::Result<bool> {
    if !lock_user(conn, tenant_id, user_id).await?.is_active() {
        return Ok(false);
    }
    // The session is held from here, so it is still there for the insert.
    let live: Option<Uuid> = sessions::Entity::find()
        .select_only()
        .column(sessions::Column::Id)
        .filter(sessions::Column::TenantId.eq(tenant_id))
        .filter(sessions::Column::Id.eq(session_id))
        .filter(sessions::Column::UserId.eq(user_id))
        .lock_rows(conn.get_database_backend(), RowLock::KeyShare)
        .into_tuple()
        .one(conn)
        .await
        .context("locking the session")?;
    if live.is_none() {
        return Ok(false);
    }
    session_clients::Entity::insert(session_clients::ActiveModel {
        tenant_id: Set(tenant_id),
        session_id: Set(session_id),
        application_id: Set(application_id),
        ..Default::default()
    })
    .on_conflict_do_nothing_on([
        session_clients::Column::SessionId,
        session_clients::Column::ApplicationId,
    ])
    .exec_without_returning(conn)
    .await
    .context("recording the session's client")?;
    Ok(true)
}

/// Queues a logout notification for every client with a back-channel URI
/// that obtained tokens in the `ended` sessions. Call it on the transaction
/// that deletes them, before the delete (their `session_clients` cascade).
///
/// The ended sessions are locked `FOR UPDATE` first, in id order (two
/// revocations of one user's sessions — My Account's doesn't lock the user —
/// must not take them in opposite orders), so a concurrent
/// [`record_client`] either committed before (and its row is read below,
/// in a fresh read-committed snapshot) or waits until they are gone.
pub async fn queue(
    conn: &impl ConnectionTrait,
    master_key: &[u8; 32],
    tenant_id: Uuid,
    ended: Ended,
) -> anyhow::Result<()> {
    let _locked: Vec<Uuid> = sessions::Entity::find()
        .select_only()
        .column(sessions::Column::Id)
        .filter(ended_sessions(tenant_id, ended))
        .order_by_asc(sessions::Column::Id)
        .lock_rows(conn.get_database_backend(), RowLock::Update)
        .into_tuple()
        .all(conn)
        .await
        .context("locking the ended sessions")?;
    let sc = session_clients::Entity;
    let recipients = Query::select()
        .column((sc, session_clients::Column::SessionId))
        .column((sessions::Entity, sessions::Column::UserId))
        .column((sc, session_clients::Column::ApplicationId))
        .from(sc)
        .inner_join(
            sessions::Entity,
            Condition::all()
                .add(
                    Expr::col((sessions::Entity, sessions::Column::TenantId))
                        .equals((sc, session_clients::Column::TenantId)),
                )
                .add(
                    Expr::col((sessions::Entity, sessions::Column::Id))
                        .equals((sc, session_clients::Column::SessionId)),
                ),
        )
        .inner_join(
            applications::Entity,
            Condition::all()
                .add(
                    Expr::col((applications::Entity, applications::Column::TenantId))
                        .equals((sc, session_clients::Column::TenantId)),
                )
                .add(
                    Expr::col((applications::Entity, applications::Column::Id))
                        .equals((sc, session_clients::Column::ApplicationId)),
                ),
        )
        .and_where(applications::Column::BackchannelLogoutUri.is_not_null())
        .cond_where(ended_sessions(tenant_id, ended))
        .to_owned();
    let rows = conn
        .query_all(&recipients)
        .await
        .context("finding back-channel logout recipients")?;
    for row in rows {
        let read = |col: &str| row.try_get::<Uuid>("", col);
        let payload = Payload {
            sid: read("session_id").context("reading session id")?,
            sub: read("user_id").context("reading user id")?,
        };
        let app_id = read("application_id").context("reading application id")?;
        let rendered = Rendered {
            kind: KIND.to_owned(),
            subject: "Back-channel logout".to_owned(),
            body: Zeroizing::new(serde_json::to_string(&payload)?),
        };
        let msg = NewMessage {
            tenant_id,
            channel: Channel::Backchannel,
            recipient: &app_id.to_string(),
            rendered: &rendered,
            ttl: Duration::hours(TTL_HOURS),
        };
        outbox::enqueue(conn, master_key, msg).await?;
    }
    Ok(())
}

/// The `sessions` rows `ended` names (columns qualified by table, so the
/// condition also fits a join).
fn ended_sessions(tenant_id: Uuid, ended: Ended) -> Condition {
    let tenant = Condition::all().add(sessions::Column::TenantId.eq(tenant_id));
    match ended {
        Ended::Session(id) => tenant.add(sessions::Column::Id.eq(id)),
        Ended::User { user_id, keep } => tenant
            .add(sessions::Column::UserId.eq(user_id))
            .add_option(keep.map(|keep| sessions::Column::Id.ne(keep))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_round_trips() {
        let p = Payload {
            sid: Uuid::now_v7(),
            sub: Uuid::now_v7(),
        };
        let text = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<Payload>(&text).unwrap(), p);
    }

    #[test]
    fn only_an_enabled_user_is_active() {
        assert_eq!(UserLock::from_disabled(false), UserLock::Active);
        assert_eq!(UserLock::from_disabled(true), UserLock::Disabled);
        assert!(UserLock::Active.is_active());
        assert!(!UserLock::Disabled.is_active());
        assert!(!UserLock::Gone.is_active());
    }

    #[test]
    fn apps_are_locked_once_each_in_id_order() {
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        assert_eq!(lock_order(&[b, a, b]), vec![a, b]);
        assert!(lock_order(&[]).is_empty());
    }
}
