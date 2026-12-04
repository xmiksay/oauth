//! `user_identities`: upstream identities linked to users, and the
//! last-sign-in-method rule, which counts them next to passwords and
//! passkeys.

use std::net::IpAddr;

use anyhow::Context;
use entity::{
    enums::LoginStage, identity_providers, login_transactions, user_identities, users,
    webauthn_credentials,
};
use sea_orm::{
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder,
    QuerySelect,
    sea_query::{Expr, Query},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{group_map, profile};
use crate::{audit, directory, passkey};

/// The upstream identity `(idp, subject)` of this tenant, if linked.
pub async fn find(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    idp_id: Uuid,
    subject: &str,
) -> anyhow::Result<Option<user_identities::Model>> {
    use user_identities::Column;
    user_identities::Entity::find()
        .filter(Column::TenantId.eq(tenant_id))
        .filter(Column::IdpId.eq(idp_id))
        .filter(Column::Subject.eq(subject))
        .one(conn)
        .await
        .context("looking up linked identity")
}

/// A user's identities with their IdP's name, oldest first.
pub async fn list(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    user_id: Uuid,
) -> anyhow::Result<Vec<(user_identities::Model, String)>> {
    use user_identities::Column;
    let rows = user_identities::Entity::find()
        .filter(Column::TenantId.eq(tenant_id))
        .filter(Column::UserId.eq(user_id))
        .order_by_asc(Column::Id)
        .all(conn)
        .await
        .context("listing linked identities")?;
    let idps = identity_providers::Entity::find()
        .filter(identity_providers::Column::TenantId.eq(tenant_id))
        .filter(identity_providers::Column::Id.is_in(rows.iter().map(|r| r.idp_id)))
        .all(conn)
        .await
        .context("loading identity provider names")?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let name = idps
                .iter()
                .find(|idp| idp.id == row.idp_id)
                .map_or_else(String::new, |idp| idp.name.clone());
            (row, name)
        })
        .collect())
}

/// An upstream identity waiting on a login transaction (stage `link`) for
/// the local sign-in that links it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub idp_id: Uuid,
    /// The IdP's `generation` the identity was verified at.
    pub generation: i64,
    pub subject: String,
    pub email: Option<String>,
    pub name: Option<String>,
    /// What the token said for the group mappings; applied when the link
    /// completes the sign-in. Absent in transactions parked before.
    #[serde(default)]
    pub mapped: super::group_map::Mapped,
}

/// Why a link was refused.
#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    /// The identity belongs to someone, or the user already has one of
    /// this IdP.
    #[error("the identity is already linked")]
    AlreadyLinked,
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

pub struct NewIdentity<'a> {
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub idp_id: Uuid,
    pub subject: &'a str,
    pub email: Option<&'a str>,
}

pub async fn link(
    conn: &impl ConnectionTrait,
    new: NewIdentity<'_>,
) -> Result<user_identities::Model, LinkError> {
    let now = chrono::Utc::now().fixed_offset();
    let row = user_identities::ActiveModel {
        id: Set(Uuid::now_v7()),
        tenant_id: Set(new.tenant_id),
        user_id: Set(new.user_id),
        idp_id: Set(new.idp_id),
        subject: Set(new.subject.to_owned()),
        email: Set(new.email.and_then(profile::clean_email)),
        linked_at: Set(now),
        last_used_at: Set(Some(now)),
    };
    user_identities::Entity::insert(row)
        .exec_with_returning(conn)
        .await
        .map_err(|err| {
            if directory::violates_any_unique(&err) {
                LinkError::AlreadyLinked
            } else {
                LinkError::Internal(anyhow::Error::new(err).context("linking identity"))
            }
        })
}

/// Records a sign-in with the identity (and the email it came with);
/// `false` = it was unlinked meanwhile.
pub async fn touch(
    conn: &impl ConnectionTrait,
    identity: &user_identities::Model,
    email: Option<&str>,
) -> anyhow::Result<bool> {
    let result = user_identities::Entity::update_many()
        .col_expr(
            user_identities::Column::LastUsedAt,
            Expr::current_timestamp(),
        )
        .col_expr(
            user_identities::Column::Email,
            Expr::value(email.and_then(profile::clean_email)),
        )
        .filter(user_identities::Column::Id.eq(identity.id))
        .exec(conn)
        .await
        .context("recording identity use")?;
    Ok(result.rows_affected == 1)
}

pub async fn find_for_user(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    user_id: Uuid,
    id: Uuid,
) -> anyhow::Result<Option<user_identities::Model>> {
    user_identities::Entity::find_by_id(id)
        .filter(user_identities::Column::TenantId.eq(tenant_id))
        .filter(user_identities::Column::UserId.eq(user_id))
        .one(conn)
        .await
        .context("loading linked identity")
}

/// The ways a user can sign in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Methods {
    pub password: bool,
    pub passkeys: u64,
    pub identities: u64,
}

impl Methods {
    pub fn any(self) -> bool {
        self.password || self.passkeys > 0 || self.identities > 0
    }

    /// Whether one passkey can go without leaving the user locked out.
    pub fn can_drop_passkey(self) -> bool {
        self.password || self.identities > 0 || self.passkeys > 1
    }

    /// Whether one linked identity can go without leaving the user locked out.
    pub fn can_drop_identity(self) -> bool {
        self.password || self.passkeys > 0 || self.identities > 1
    }

    /// Whether all passkeys can go (an admin's Reset MFA).
    pub fn can_drop_passkeys(self) -> bool {
        self.passkeys == 0 || self.password || self.identities > 0
    }
}

/// Identities at a disabled IdP don't count: they can't sign anyone in.
pub async fn methods(conn: &impl ConnectionTrait, user: &users::Model) -> anyhow::Result<Methods> {
    Ok(Methods {
        password: user.password_hash.is_some(),
        passkeys: passkey::store::count(conn, user.tenant_id, user.id).await?,
        identities: user_identities::Entity::find()
            .filter(user_identities::Column::TenantId.eq(user.tenant_id))
            .filter(user_identities::Column::UserId.eq(user.id))
            .filter(
                user_identities::Column::IdpId.in_subquery(
                    Query::select()
                        .column(identity_providers::Column::Id)
                        .from(identity_providers::Entity)
                        .and_where(identity_providers::Column::TenantId.eq(user.tenant_id))
                        .and_where(identity_providers::Column::Enabled.eq(true))
                        .to_owned(),
                ),
            )
            .count(conn)
            .await
            .context("counting linked identities")?,
    })
}

/// Identities linked through `idp`.
pub async fn linked_users(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    idp_id: Uuid,
) -> anyhow::Result<u64> {
    user_identities::Entity::find()
        .filter(user_identities::Column::TenantId.eq(tenant_id))
        .filter(user_identities::Column::IdpId.eq(idp_id))
        .count(conn)
        .await
        .context("counting linked identities")
}

/// Unlinks everyone from `idp`, drops its round trips in flight and sends
/// login transactions parked on it back to the password stage (its issuer,
/// client or discovery URL changed: the old subjects mean nothing any
/// more), and drops the memberships its mappings keep (nothing would keep
/// them in line any more; each removal audited as `actor`). Returns how
/// many identities and memberships went.
pub async fn unlink_all(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    idp_id: Uuid,
    actor: audit::Actor,
    ip: Option<IpAddr>,
) -> anyhow::Result<(u64, u64)> {
    // login_transactions before federation_states: the same table order as
    // the sweeper (and as login completion), so the two never wait on each
    // other's rows the other way round.
    release_parked(conn, tenant_id, idp_id).await?;
    entity::federation_states::Entity::delete_many()
        .filter(entity::federation_states::Column::TenantId.eq(tenant_id))
        .filter(entity::federation_states::Column::IdpId.eq(idp_id))
        .exec(conn)
        .await
        .context("dropping federation states")?;
    let removed = user_identities::Entity::delete_many()
        .filter(user_identities::Column::TenantId.eq(tenant_id))
        .filter(user_identities::Column::IdpId.eq(idp_id))
        .exec(conn)
        .await
        .context("unlinking identities")?;
    let memberships = group_map::drop_owned(conn, tenant_id, idp_id, None, None, actor, ip).await?;
    Ok((removed.rows_affected, memberships))
}

/// Users for whom `idp` is the only way in: no password, no passkey, no
/// identity of another enabled IdP. Disabling or deleting the IdP locks them out.
pub async fn users_only_via(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    idp_id: Uuid,
) -> anyhow::Result<u64> {
    use user_identities::Column;
    let without_password = Query::select()
        .column(users::Column::Id)
        .from(users::Entity)
        .and_where(users::Column::TenantId.eq(tenant_id))
        .and_where(users::Column::PasswordHash.is_null())
        .to_owned();
    let with_passkey = Query::select()
        .column(webauthn_credentials::Column::UserId)
        .from(webauthn_credentials::Entity)
        .and_where(webauthn_credentials::Column::TenantId.eq(tenant_id))
        .to_owned();
    let enabled_idps = Query::select()
        .column(identity_providers::Column::Id)
        .from(identity_providers::Entity)
        .and_where(identity_providers::Column::TenantId.eq(tenant_id))
        .and_where(identity_providers::Column::Enabled.eq(true))
        .to_owned();
    let via_other_idp = Query::select()
        .column(Column::UserId)
        .from(user_identities::Entity)
        .and_where(Column::TenantId.eq(tenant_id))
        .and_where(Column::IdpId.ne(idp_id))
        .and_where(Column::IdpId.in_subquery(enabled_idps))
        .to_owned();
    user_identities::Entity::find()
        .filter(Column::TenantId.eq(tenant_id))
        .filter(Column::IdpId.eq(idp_id))
        .filter(Column::UserId.in_subquery(without_password))
        .filter(Column::UserId.not_in_subquery(with_passkey))
        .filter(Column::UserId.not_in_subquery(via_other_idp))
        .count(conn)
        .await
        .context("counting users only signing in through the IdP")
}

/// Sends logins parked at stage `link` on `idp_id` back to `password`
/// (JSON matched here; the caller holds the IdP `FOR UPDATE`).
async fn release_parked(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    idp_id: Uuid,
) -> anyhow::Result<()> {
    use login_transactions::Column;
    let parked: Vec<(Uuid, Option<serde_json::Value>)> = login_transactions::Entity::find()
        .select_only()
        .column(Column::Id)
        .column(Column::PendingIdentity)
        .filter(Column::TenantId.eq(tenant_id))
        .filter(Column::Stage.eq(LoginStage::Link))
        .into_tuple()
        .all(conn)
        .await
        .context("finding parked logins")?;
    let ids: Vec<Uuid> = parked
        .into_iter()
        .filter(|(_, pending)| parked_on(pending.as_ref(), idp_id))
        .map(|(id, _)| id)
        .collect();
    login_transactions::Entity::update_many()
        .col_expr(Column::Stage, Expr::val(LoginStage::Password))
        .col_expr(
            Column::PendingIdentity,
            Expr::val(None::<serde_json::Value>),
        )
        .filter(Column::TenantId.eq(tenant_id))
        .filter(Column::Stage.eq(LoginStage::Link))
        .filter(Column::Id.is_in(ids))
        .exec(conn)
        .await
        .context("releasing parked logins")?;
    Ok(())
}

/// Whether a parked identity (`authn::federation_pending`) names `idp_id`.
fn parked_on(pending: Option<&serde_json::Value>, idp_id: Uuid) -> bool {
    pending
        .and_then(|p| p.get("idp_id"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|id| id == idp_id.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn logins_are_parked_on_the_named_idp() {
        let idp = Uuid::now_v7();
        let on = serde_json::json!({ "idp_id": idp.to_string(), "subject": "s" });
        assert!(parked_on(Some(&on), idp));
        assert!(!parked_on(Some(&on), Uuid::now_v7()));
        assert!(!parked_on(Some(&serde_json::json!({})), idp));
        assert!(!parked_on(None, idp));
    }

    use super::*;

    fn m(password: bool, passkeys: u64, identities: u64) -> Methods {
        Methods {
            password,
            passkeys,
            identities,
        }
    }

    #[test]
    fn last_method_rule() {
        assert!(!m(false, 0, 0).any());
        assert!(m(false, 0, 1).any());
        assert!(!m(false, 1, 0).can_drop_passkey());
        assert!(m(false, 1, 1).can_drop_passkey());
        assert!(m(false, 2, 0).can_drop_passkey());
        assert!(!m(false, 0, 1).can_drop_identity());
        assert!(m(true, 0, 1).can_drop_identity());
        assert!(m(false, 1, 1).can_drop_identity());
        assert!(m(false, 0, 2).can_drop_identity());
        assert!(!m(false, 2, 0).can_drop_passkeys());
        assert!(m(false, 2, 1).can_drop_passkeys());
        assert!(m(true, 2, 0).can_drop_passkeys());
        assert!(m(false, 0, 0).can_drop_passkeys());
    }
}
