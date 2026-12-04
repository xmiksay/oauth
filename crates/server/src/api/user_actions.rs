//! Admin actions on a user: password reset, MFA reset, sessions.

use axum::{extract::State, http::StatusCode};
use entity::{enums::NotifyEvent, sessions, tenants, user_recovery_codes, user_totp, users};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    Caller,
    extract::{Json, Path},
    guard::{ensure_can_modify_user, find_user, lock_user},
    ts,
};
use crate::{
    app::AppState,
    audit::{EventType, Target},
    authz::{Access, Area},
    config::Config,
    directory::{self, password},
    error::{AppError, AppResult},
    federation, notify, passkey, telegram,
};

pub fn session_view(s: &sessions::Model, current: Option<Uuid>) -> Value {
    json!({
        "id": s.id,
        "amr": s.amr,
        "auth_time": ts(&s.auth_time),
        "ip": s.ip,
        "user_agent": s.user_agent,
        "created_at": ts(&s.created_at),
        "expires_at": ts(&s.expires_at),
        "current": current == Some(s.id),
    })
}

/// The user's unexpired sessions, newest first (a handful per user, so
/// unpaginated).
pub async fn list_sessions(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    user_id: Uuid,
) -> AppResult<Vec<sessions::Model>> {
    Ok(sessions::Entity::find()
        .filter(sessions::Column::TenantId.eq(tenant_id))
        .filter(sessions::Column::UserId.eq(user_id))
        .filter(sessions::Column::ExpiresAt.gt(chrono::Utc::now().fixed_offset()))
        .order_by_desc(sessions::Column::Id)
        .all(conn)
        .await?)
}

/// Deletes the user's TOTP enrollment and recovery codes.
pub async fn delete_mfa(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    user_id: Uuid,
) -> AppResult<()> {
    user_totp::Entity::delete_many()
        .filter(user_totp::Column::TenantId.eq(tenant_id))
        .filter(user_totp::Column::UserId.eq(user_id))
        .exec(conn)
        .await?;
    user_recovery_codes::Entity::delete_many()
        .filter(user_recovery_codes::Column::TenantId.eq(tenant_id))
        .filter(user_recovery_codes::Column::UserId.eq(user_id))
        .exec(conn)
        .await?;
    Ok(())
}

/// The password an admin sets: the given one (`must_change` defaults to
/// true), or a generated one-time password, which must always be changed.
pub struct ChosenPassword {
    pub value: Zeroizing<String>,
    pub generated: bool,
    pub must_change: bool,
}

impl ChosenPassword {
    pub fn new(given: Option<String>, must_change: Option<bool>) -> anyhow::Result<Self> {
        Ok(match given {
            Some(value) => Self {
                value: Zeroizing::new(value),
                generated: false,
                must_change: must_change.unwrap_or(true),
            },
            None => Self {
                value: Zeroizing::new(password::generate_one_time()?),
                generated: true,
                must_change: true,
            },
        })
    }

    /// The value to show the admin once: only a generated password.
    pub fn one_time(&self) -> Option<&str> {
        self.generated.then_some(self.value.as_str())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResetPassword {
    /// Omitted: a one-time password is generated and returned.
    password: Option<String>,
    /// Defaults to `true`.
    must_change_password: Option<bool>,
}

/// Who resets a user's credentials, as the user's notice names them.
#[derive(Clone, Copy)]
pub enum Resetter {
    /// An administrator of the user's own tenant.
    TenantAdmin,
    /// A system Global Admin (`tenant_users`).
    SystemAdmin,
}

impl Resetter {
    fn password_notice(self) -> &'static str {
        match self {
            Self::TenantAdmin => "reset by an administrator",
            Self::SystemAdmin => "reset by a system administrator",
        }
    }

    fn mfa_notice(self) -> &'static str {
        match self {
            Self::TenantAdmin => "second factors removed by an administrator",
            Self::SystemAdmin => "second factors removed by a system administrator",
        }
    }
}

/// Sets `chosen` as `user`'s password on `txn`, signing them out everywhere
/// (sessions, refresh tokens, opaque access tokens —
/// `directory::set_password`), and tells them. Returns the audit details.
/// The caller has loaded `user` in `tenant` and authorized the change.
pub async fn apply_password_reset(
    txn: &impl ConnectionTrait,
    config: &Config,
    tenant: &tenants::Model,
    user: &users::Model,
    chosen: &ChosenPassword,
    by: Resetter,
) -> AppResult<Map<String, Value>> {
    directory::set_password(
        txn,
        &config.master_key,
        tenant.id,
        user.id,
        &chosen.value,
        chosen.must_change,
    )
    .await?;
    let facts = notify::change(by.password_notice());
    notify::event(
        txn,
        config,
        tenant,
        user,
        NotifyEvent::PasswordChanged,
        &facts,
    )
    .await?;
    Ok(Map::from_iter([
        ("must_change_password".into(), json!(chosen.must_change)),
        ("generated".into(), json!(chosen.generated)),
    ]))
}

/// The reset-password response: the one-time password only when generated.
pub fn password_reset_body(chosen: &ChosenPassword) -> axum::Json<Value> {
    axum::Json(json!({
        "one_time_password": chosen.one_time(),
        "must_change_password": chosen.must_change,
    }))
}

pub async fn reset_password(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
    Json(body): Json<ResetPassword>,
) -> AppResult<axum::Json<Value>> {
    caller.require(Area::Directory, Access::Write)?;
    let chosen = ChosenPassword::new(body.password, body.must_change_password)?;
    let tenant_id = caller.tenant_id();
    let txn = crate::db::begin(&state.db).await?;
    let user = lock_user(&txn, tenant_id, id).await?;
    ensure_can_modify_user(&txn, &caller, id).await?;
    let details = apply_password_reset(
        &txn,
        &state.config,
        &caller.tenant,
        &user,
        &chosen,
        Resetter::TenantAdmin,
    )
    .await?;
    caller
        .audit(
            &txn,
            EventType::UserPasswordReset,
            Some(Target::User(id)),
            Value::Object(details),
        )
        .await?;
    txn.commit().await?;
    Ok(password_reset_body(&chosen))
}

/// Removes TOTP, recovery codes, passkeys and the Telegram link of `user`
/// (locked by the caller — `lock_user` — so a concurrent password change
/// can't slip past the check): they sign in with the password only and may
/// enroll again. A user WITHOUT a password who has passkeys is refused
/// (409): their passkeys are their only way in, so an administrator resets
/// the password first (`reset-password`, a one-time password the user must
/// change) and then the MFA. Returns the audit details.
pub async fn apply_mfa_reset(
    txn: &impl ConnectionTrait,
    config: &Config,
    tenant: &tenants::Model,
    user: &users::Model,
    by: Resetter,
) -> AppResult<Map<String, Value>> {
    let methods = federation::identities::methods(txn, user).await?;
    let passkeys = methods.passkeys;
    if !methods.can_drop_passkeys() {
        return Err(AppError::Conflict(
            "the user has no password, so removing their passkeys would lock them out: \
             reset their password first"
                .into(),
        ));
    }
    delete_mfa(txn, tenant.id, user.id).await?;
    passkey::store::remove_all(txn, tenant.id, user.id).await?;
    let telegram_unlinked = telegram::links::unlink(txn, tenant.id, user.id).await?;
    let facts = notify::change(by.mfa_notice());
    notify::event(txn, config, tenant, user, NotifyEvent::MfaChanged, &facts).await?;
    Ok(Map::from_iter([
        ("passkeys_removed".into(), json!(passkeys)),
        ("telegram_unlinked".into(), json!(telegram_unlinked)),
    ]))
}

pub async fn reset_mfa(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> AppResult<StatusCode> {
    caller.require(Area::Directory, Access::Write)?;
    let txn = crate::db::begin(&state.db).await?;
    let user = lock_user(&txn, caller.tenant_id(), id).await?;
    ensure_can_modify_user(&txn, &caller, id).await?;
    let details = apply_mfa_reset(
        &txn,
        &state.config,
        &caller.tenant,
        &user,
        Resetter::TenantAdmin,
    )
    .await?;
    caller
        .audit(
            &txn,
            EventType::UserMfaReset,
            Some(Target::User(id)),
            Value::Object(details),
        )
        .await?;
    txn.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn sessions(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> AppResult<axum::Json<Value>> {
    caller.require(Area::Directory, Access::Read)?;
    let conn = &state.db;
    find_user(conn, caller.tenant_id(), id).await?;
    let items: Vec<Value> = list_sessions(conn, caller.tenant_id(), id)
        .await?
        .iter()
        .map(|s| session_view(s, None))
        .collect();
    Ok(axum::Json(json!({ "items": items })))
}

/// Entra `revokeSignInSessions`: every session, refresh token and opaque
/// access token of the user (JWT access tokens expire on their own).
pub async fn revoke_sessions(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> AppResult<StatusCode> {
    caller.require(Area::Directory, Access::Write)?;
    let tenant_id = caller.tenant_id();
    let txn = crate::db::begin(&state.db).await?;
    find_user(&txn, tenant_id, id).await?;
    ensure_can_modify_user(&txn, &caller, id).await?;
    directory::revoke_credentials(&txn, &state.config.master_key, tenant_id, id, None).await?;
    caller
        .audit(
            &txn,
            EventType::UserSessionsRevoke,
            Some(Target::User(id)),
            Value::Null,
        )
        .await?;
    txn.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::Resetter;

    #[test]
    fn notices_name_who_reset_the_user() {
        let tenant = Resetter::TenantAdmin;
        let system = Resetter::SystemAdmin;
        assert_eq!(tenant.password_notice(), "reset by an administrator");
        assert_eq!(system.password_notice(), "reset by a system administrator");
        assert_eq!(
            tenant.mfa_notice(),
            "second factors removed by an administrator"
        );
        assert_eq!(
            system.mfa_notice(),
            "second factors removed by a system administrator"
        );
    }
}
