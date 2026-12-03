//! Lookup-or-insert of a client secret (#124): a caller-supplied value the
//! app already holds is not registered twice. Shared by `POST …/secrets` and
//! `oauth apply`.

use entity::{applications, client_secrets};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder};
use zeroize::Zeroizing;

use super::apps_secrets::insert;
use crate::{
    error::{AppError, AppResult},
    secret,
};

/// What [`register`] did.
pub(crate) enum Registered {
    /// The supplied value was already registered: that secret, unchanged.
    Existing(client_secrets::Model),
    /// A new row and its plaintext.
    Created(client_secrets::Model, Zeroizing<String>),
}

/// How a supplied value's hash relates to the app's stored secrets.
#[derive(Debug, PartialEq)]
enum Match<'a> {
    None,
    Live(&'a client_secrets::Model),
    /// Only expired secrets carry it.
    Expired,
}

/// Compares every row's hash in constant time, like client authentication
/// does (`oidc::client_auth`), rather than looking it up by an index. A
/// live row wins over an expired one: rows registered before #124 may share
/// a hash.
fn find_match<'a>(
    rows: &'a [client_secrets::Model],
    wanted: &[u8],
    now: chrono::DateTime<chrono::FixedOffset>,
) -> Match<'a> {
    rows.iter()
        .filter(|row| secret::ct_eq(&row.secret_hash, wanted))
        .fold(Match::None, |found, row| match found {
            Match::Live(_) => found,
            _ if row.expires_at.is_none_or(|exp| exp > now) => Match::Live(row),
            _ => Match::Expired,
        })
}

/// [`insert`], except that a `supplied` value the app already holds returns
/// that secret instead (its `days` / `description` / `managed` are not
/// applied). The
/// lookup comes before the cap, so a repeat succeeds on an app at the cap; a
/// value held only by an expired secret is a 409 (neither a dead secret nor
/// a second row with its hash).
/// `app` must be locked by this transaction (`lock_app`): there is no unique
/// index on the hash (rows registered before #124 may repeat one, and
/// deduplicating them would delete live credentials), so the app row lock is
/// what keeps two concurrent identical registrations from both inserting:
/// the second waits for the first to commit, and its lookup — a new
/// statement under READ COMMITTED — then sees the first one's row. An app
/// inserted by this same transaction (`oauth apply`) needs no lock: no
/// other transaction can see it before commit.
pub(crate) async fn register(
    conn: &impl ConnectionTrait,
    app: &applications::Model,
    days: Option<i64>,
    description: Option<String>,
    supplied: Option<Zeroizing<String>>,
    managed: bool,
) -> AppResult<Registered> {
    if let Some(value) = &supplied {
        let rows = client_secrets::Entity::find()
            .filter(client_secrets::Column::TenantId.eq(app.tenant_id))
            .filter(client_secrets::Column::ApplicationId.eq(app.id))
            .order_by_asc(client_secrets::Column::Id)
            .all(conn)
            .await?;
        let now = chrono::Utc::now().fixed_offset();
        match find_match(&rows, &secret::hash(value), now) {
            Match::Live(existing) => return Ok(Registered::Existing(existing.clone())),
            Match::Expired => {
                return Err(AppError::Conflict(
                    "this secret value expired; register a new value or delete the expired secret"
                        .into(),
                ));
            }
            Match::None => {}
        }
    }
    let (created, value) = insert(conn, app, days, description, supplied, managed).await?;
    Ok(Registered::Created(created, value))
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use uuid::Uuid;

    use super::*;

    fn row(hash: &str, expires_at: Option<i64>) -> client_secrets::Model {
        let now = chrono::Utc::now().fixed_offset();
        client_secrets::Model {
            id: Uuid::now_v7(),
            tenant_id: Uuid::nil(),
            application_id: Uuid::nil(),
            secret_hash: secret::hash(hash),
            hint: String::new(),
            description: None,
            expires_at: expires_at.map(|d| now + Duration::days(d)),
            created_at: now,
            expiry_notified_at: None,
            managed: false,
        }
    }

    #[test]
    fn matches() {
        let now = chrono::Utc::now().fixed_offset();
        let wanted = secret::hash("a");
        assert_eq!(find_match(&[], &wanted, now), Match::None);
        let other = [row("b", Some(1)), row("c", None)];
        assert_eq!(find_match(&other, &wanted, now), Match::None);
        let live = [row("b", None), row("a", Some(1))];
        assert_eq!(find_match(&live, &wanted, now), Match::Live(&live[1]));
        let never = [row("a", None)];
        assert_eq!(find_match(&never, &wanted, now), Match::Live(&never[0]));
        let dead = [row("a", Some(-1)), row("b", None)];
        assert_eq!(find_match(&dead, &wanted, now), Match::Expired);
        // A live duplicate wins over an expired one, either order.
        let both = [row("a", Some(-1)), row("a", Some(1))];
        assert_eq!(find_match(&both, &wanted, now), Match::Live(&both[1]));
        let both = [row("a", Some(1)), row("a", Some(-1))];
        assert_eq!(find_match(&both, &wanted, now), Match::Live(&both[0]));
    }
}
