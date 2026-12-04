//! Refresh tokens: opaque, single use, rotated on every redemption. All
//! rotations of one grant form a family; presenting an already-rotated token
//! means it leaked, so the whole family is revoked (OAuth 2.1 §4.3.1,
//! RFC 9700 §4.14.2). A family's absolute lifetime is fixed when it starts —
//! rotation never extends it.

use anyhow::Context;
use chrono::{DateTime, FixedOffset};
use entity::{opaque_access_tokens, refresh_tokens};
use sea_orm::{
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter,
    sea_query::{Condition, Expr, ExprTrait, Query, SelectStatement},
};
use uuid::Uuid;

use crate::{db, secret, tokens::opaque};

pub use super::scope_revoke::revoke_by_scope;

#[derive(Debug, PartialEq, Eq)]
pub enum State {
    Active,
    /// Already exchanged once: replay of a rotated token.
    Reused,
    Revoked,
    Expired,
}

pub fn state(row: &refresh_tokens::Model, now: DateTime<FixedOffset>) -> State {
    if row.revoked_at.is_some() {
        State::Revoked
    } else if row.rotated_at.is_some() {
        State::Reused
    } else if row.expires_at <= now {
        State::Expired
    } else {
        State::Active
    }
}

pub struct NewRefresh<'a> {
    pub tenant_id: Uuid,
    pub family_id: Uuid,
    pub client_app_id: Uuid,
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub authorization_code_id: Option<Uuid>,
    /// OIDC scopes + bare resource scope values (as on the code).
    pub scopes: &'a [String],
    pub resource_app_id: Option<Uuid>,
    pub amr: &'a [String],
    pub auth_time: DateTime<FixedOffset>,
    pub expires_at: DateTime<FixedOffset>,
}

pub async fn issue(conn: &impl ConnectionTrait, new: NewRefresh<'_>) -> anyhow::Result<String> {
    let token = secret::random_token()?;
    let row = refresh_tokens::ActiveModel {
        id: Set(Uuid::now_v7()),
        tenant_id: Set(new.tenant_id),
        token_hash: Set(secret::hash(&token)),
        family_id: Set(new.family_id),
        application_id: Set(new.client_app_id),
        user_id: Set(new.user_id),
        session_id: Set(new.session_id),
        authorization_code_id: Set(new.authorization_code_id),
        scopes: Set(new.scopes.into()),
        resource_application_id: Set(new.resource_app_id),
        amr: Set(new.amr.into()),
        auth_time: Set(new.auth_time),
        expires_at: Set(new.expires_at),
        rotated_at: Set(None),
        revoked_at: Set(None),
        ..Default::default()
    };
    refresh_tokens::Entity::insert(row)
        .exec_without_returning(conn)
        .await
        .context("storing refresh token")?;
    Ok(token)
}

pub async fn find(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    token: &str,
) -> anyhow::Result<Option<refresh_tokens::Model>> {
    refresh_tokens::Entity::find()
        .filter(refresh_tokens::Column::TenantId.eq(tenant_id))
        .filter(refresh_tokens::Column::TokenHash.eq(secret::hash(token)))
        .one(conn)
        .await
        .context("looking up refresh token")
}

/// Atomically marks `id` (of `family_id`) rotated. `false` = somebody else
/// rotated or revoked it first, or its family is (being) revoked — treat as
/// reuse.
///
/// The family check closes a race with [`revoke_family`]: without it a
/// rotation could commit a new token that a concurrent revocation's
/// snapshot never saw.
pub async fn mark_rotated(
    conn: &impl ConnectionTrait,
    id: Uuid,
    family_id: Uuid,
) -> anyhow::Result<bool> {
    use refresh_tokens::Column;
    let revoked_in_family = Query::select()
        .column(Column::Id)
        .from(refresh_tokens::Entity)
        .and_where(Column::FamilyId.eq(family_id))
        .and_where(Column::RevokedAt.is_not_null())
        .to_owned();
    let result = refresh_tokens::Entity::update_many()
        .col_expr(Column::RotatedAt, Expr::current_timestamp())
        .filter(Column::Id.eq(id))
        .filter(Column::RotatedAt.is_null())
        .filter(Column::RevokedAt.is_null())
        .filter(Expr::exists(db::materialized(revoked_in_family)).not())
        .exec(conn)
        .await
        .context("rotating refresh token")?;
    Ok(result.rows_affected == 1)
}
/// True if any token of the family was revoked: the whole grant is dead.
pub async fn family_revoked(conn: &impl ConnectionTrait, family_id: Uuid) -> anyhow::Result<bool> {
    let revoked = refresh_tokens::Entity::find()
        .filter(refresh_tokens::Column::FamilyId.eq(family_id))
        .filter(refresh_tokens::Column::RevokedAt.is_not_null())
        .one(conn)
        .await
        .context("checking refresh token family")?;
    Ok(revoked.is_some())
}

/// Bound on revocation passes. Rotations racing the passes could in theory
/// keep adding rows; any leftover is still dead, because `mark_rotated`
/// refuses to rotate within a family that has a revoked row and
/// introspection treats such a family as inactive.
const MAX_REVOKE_PASSES: usize = 4;

/// Revokes the refresh tokens `matching` names, re-running the UPDATE until
/// it changes nothing. A rotation in flight holds the lock on the token it
/// rotates (always an unrevoked one, so the first pass waits for it); once
/// it commits, its new token is visible to the next pass's fresh snapshot.
async fn revoke_until_stable(
    conn: &impl ConnectionTrait,
    matching: Condition,
) -> anyhow::Result<()> {
    for _ in 0..MAX_REVOKE_PASSES {
        let result = refresh_tokens::Entity::update_many()
            .col_expr(refresh_tokens::Column::RevokedAt, Expr::current_timestamp())
            .filter(refresh_tokens::Column::RevokedAt.is_null())
            .filter(matching.clone())
            .exec(conn)
            .await
            .context("revoking refresh tokens")?;
        if result.rows_affected == 0 {
            return Ok(());
        }
    }
    tracing::warn!("refresh revocation still changing rows after {MAX_REVOKE_PASSES} passes");
    Ok(())
}

/// `SELECT family_id FROM refresh_tokens WHERE matching`.
fn families(matching: Condition) -> SelectStatement {
    Query::select()
        .column(refresh_tokens::Column::FamilyId)
        .from(refresh_tokens::Entity)
        .cond_where(matching)
        .to_owned()
}

/// Revokes every family with a token `matching` names, and the opaque
/// access tokens minted from them. The subquery reads the table the UPDATE
/// writes, so it is [`db::materialized`].
async fn revoke_families_where(
    conn: &impl ConnectionTrait,
    matching: Condition,
) -> anyhow::Result<()> {
    revoke_until_stable(
        conn,
        Condition::all().add(
            refresh_tokens::Column::FamilyId
                .in_subquery(db::materialized(families(matching.clone()))),
        ),
    )
    .await?;
    opaque::revoke_where(
        conn,
        opaque_access_tokens::Column::FamilyId.in_subquery(families(matching)),
    )
    .await
    .context("revoking opaque tokens of revoked families")
}

/// A withdrawn consent grant: revokes what `client` obtained for
/// `resource` — for one user, or (`user_id = None`, an admin grant) for
/// everyone. Refresh families, and every opaque access token for the pair
/// (JWTs can't be recalled; they expire).
pub async fn revoke_grant(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    client_app_id: Uuid,
    resource_app_id: Uuid,
    user_id: Option<Uuid>,
) -> anyhow::Result<()> {
    use opaque_access_tokens::Column as O;
    use refresh_tokens::Column as R;
    let refresh = Condition::all()
        .add(R::TenantId.eq(tenant_id))
        .add(R::ApplicationId.eq(client_app_id))
        .add(R::ResourceApplicationId.eq(resource_app_id))
        .add_option(user_id.map(|u| R::UserId.eq(u)));
    revoke_families_where(conn, refresh).await?;
    let opaque = Condition::all()
        .add(O::TenantId.eq(tenant_id))
        .add(O::ApplicationId.eq(client_app_id))
        .add(O::ResourceApplicationId.eq(resource_app_id))
        .add_option(user_id.map(|u| O::UserId.eq(u)));
    opaque::revoke_where(conn, opaque)
        .await
        .context("revoking opaque tokens of a withdrawn grant")
}

/// A signed-out device: the refresh families started in `session_id` and
/// their opaque access tokens.
pub async fn revoke_by_session(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    session_id: Uuid,
) -> anyhow::Result<()> {
    revoke_families_where(
        conn,
        Condition::all()
            .add(refresh_tokens::Column::TenantId.eq(tenant_id))
            .add(refresh_tokens::Column::SessionId.eq(session_id)),
    )
    .await
}

/// Revokes every refresh token of the family and the opaque access tokens
/// minted from it. (JWT access tokens can't be recalled; they expire.)
pub async fn revoke_family(conn: &impl ConnectionTrait, family_id: Uuid) -> anyhow::Result<()> {
    revoke_until_stable(
        conn,
        Condition::all().add(refresh_tokens::Column::FamilyId.eq(family_id)),
    )
    .await?;
    opaque::revoke_where(conn, opaque_access_tokens::Column::FamilyId.eq(family_id)).await
}

/// RFC 6749 §4.1.2: a replayed code revokes what it produced — every
/// refresh family started by it and every opaque token from the code or
/// those families.
pub async fn revoke_by_code(conn: &impl ConnectionTrait, code_id: Uuid) -> anyhow::Result<()> {
    let from_code =
        || Condition::all().add(refresh_tokens::Column::AuthorizationCodeId.eq(code_id));
    revoke_until_stable(
        conn,
        Condition::all().add(
            refresh_tokens::Column::FamilyId.in_subquery(db::materialized(families(from_code()))),
        ),
    )
    .await?;
    opaque::revoke_where(
        conn,
        Condition::any()
            .add(opaque_access_tokens::Column::AuthorizationCodeId.eq(code_id))
            .add(opaque_access_tokens::Column::FamilyId.in_subquery(families(from_code()))),
    )
    .await
    .context("revoking opaque tokens of a replayed code")
}
#[cfg(test)]
mod tests {
    use chrono::Duration;
    use entity::StringList;

    use super::*;

    fn row() -> refresh_tokens::Model {
        let now = chrono::Utc::now().fixed_offset();
        refresh_tokens::Model {
            id: Uuid::now_v7(),
            tenant_id: Uuid::nil(),
            token_hash: vec![0; 32],
            family_id: Uuid::now_v7(),
            application_id: Uuid::nil(),
            user_id: Uuid::nil(),
            session_id: Uuid::nil(),
            authorization_code_id: None,
            scopes: StringList::default(),
            resource_application_id: None,
            amr: StringList::default(),
            auth_time: now,
            created_at: now,
            expires_at: now + Duration::hours(1),
            rotated_at: None,
            revoked_at: None,
        }
    }

    #[test]
    fn family_state_machine() {
        let now = chrono::Utc::now().fixed_offset();
        let mut r = row();
        assert_eq!(state(&r, now), State::Active);
        assert_eq!(state(&r, now + Duration::hours(2)), State::Expired);
        r.rotated_at = Some(now);
        assert_eq!(state(&r, now), State::Reused);
        // Rotation is checked before expiry: replaying a rotated token after
        // it expired still trips family revocation.
        assert_eq!(state(&r, now + Duration::hours(2)), State::Reused);
        r.revoked_at = Some(now);
        assert_eq!(state(&r, now), State::Revoked);
    }
}
