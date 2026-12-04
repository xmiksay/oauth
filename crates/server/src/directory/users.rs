//! Users and directory role assignments.

use anyhow::Context;
use entity::{
    directory_role_assignments,
    enums::{DirectoryRole, EmailTokenPurpose, UserType},
    opaque_access_tokens, refresh_tokens, sessions, users,
};
use sea_orm::{
    ActiveModelTrait,
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter,
    sea_query::{Condition, Expr, OnConflict, Query},
};
use uuid::Uuid;

use crate::{backchannel, device_flow, mail::tokens, tokens::opaque};

use super::{
    DirectoryError, display_name, password, reject_control_chars, violates_foreign_key,
    violates_unique,
};

pub struct NewUser<'a> {
    pub email: &'a str,
    pub display_name: &'a str,
    /// `None` creates a user without a local password.
    pub password: Option<&'a str>,
    pub must_change_password: bool,
    /// An administrator (`POST users`) or a verified upstream identity
    /// (federation JIT) vouches for the address; every other path starts
    /// unverified.
    pub email_verified: bool,
    pub disabled: bool,
}

/// Minimal shape check; deliverability is proven by verification (M1b), not
/// by a regex.
pub fn normalize_email(raw: &str) -> Result<String, DirectoryError> {
    let email = raw.trim();
    // First, so the error below never echoes control characters back.
    reject_control_chars(email, "email address")?;
    let valid = email.len() <= 254
        && !email.chars().any(char::is_whitespace)
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        });
    if !valid {
        return Err(DirectoryError::Invalid(format!(
            "`{email}` is not a valid email address"
        )));
    }
    Ok(email.to_owned())
}

pub async fn create_user(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    new: NewUser<'_>,
) -> Result<users::Model, DirectoryError> {
    let email = normalize_email(new.email)?;
    let display_name = display_name(new.display_name, "user")?;
    let password_hash = match new.password {
        Some(pw) => {
            password::validate(pw)?;
            Some(password::hash(pw).await?)
        }
        None => None,
    };
    let row = users::ActiveModel {
        id: Set(Uuid::now_v7()),
        tenant_id: Set(tenant_id),
        user_type: Set(UserType::Member),
        email: Set(email.clone()),
        email_verified: Set(new.email_verified),
        display_name: Set(display_name),
        password_hash: Set(password_hash),
        must_change_password: Set(new.must_change_password),
        disabled: Set(new.disabled),
        ..Default::default()
    };
    // `ActiveModel::insert` (not `Entity::insert`): it runs `before_save`,
    // which fills `email_key`.
    row.insert(conn).await.map_err(|err| {
        if violates_unique(&err, &crate::db::errors::USERS_TENANT_EMAIL) {
            DirectoryError::EmailTaken(email)
        } else if violates_foreign_key(&err) {
            DirectoryError::NotFound
        } else {
            anyhow::Error::new(err).context("inserting user").into()
        }
    })
}

/// Case-insensitive lookup on `email_key`: the same `entity::fold::key` the
/// entity stores (and its UNIQUE key compares), so lookup and uniqueness
/// always agree.
pub async fn find_user_by_email(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    email: &str,
) -> anyhow::Result<Option<users::Model>> {
    // Stored emails never contain control chars, and Postgres rejects NUL in
    // a parameter — answer "not found" instead of a 500.
    if email.chars().any(char::is_control) {
        return Ok(None);
    }
    users::Entity::find()
        .filter(users::Column::TenantId.eq(tenant_id))
        .filter(users::Column::EmailKey.eq(entity::fold::key(email.trim())))
        .one(conn)
        .await
        .context("looking up user by email")
}

pub async fn set_password(
    conn: &impl ConnectionTrait,
    master_key: &[u8; 32],
    tenant_id: Uuid,
    user_id: Uuid,
    new_password: &str,
    must_change_password: bool,
) -> Result<(), DirectoryError> {
    set_password_keeping(
        conn,
        master_key,
        tenant_id,
        user_id,
        new_password,
        must_change_password,
        None,
    )
    .await
}

/// [`set_password`], sparing `keep_session` (and its tokens): a user who
/// changes their own password stays signed in where they did it. Either
/// way pending reset and invitation links stop working.
pub async fn set_password_keeping(
    conn: &impl ConnectionTrait,
    master_key: &[u8; 32],
    tenant_id: Uuid,
    user_id: Uuid,
    new_password: &str,
    must_change_password: bool,
    keep_session: Option<Uuid>,
) -> Result<(), DirectoryError> {
    password::validate(new_password)?;
    let hash = password::hash(new_password).await?;
    let result = users::Entity::update_many()
        .col_expr(users::Column::PasswordHash, Expr::value(hash))
        .col_expr(
            users::Column::MustChangePassword,
            Expr::value(must_change_password),
        )
        .col_expr(users::Column::UpdatedAt, crate::db::now(conn))
        .filter(users::Column::TenantId.eq(tenant_id))
        .filter(users::Column::Id.eq(user_id))
        .exec(conn)
        .await
        .context("updating password")?;
    if result.rows_affected == 0 {
        return Err(DirectoryError::NotFound);
    }
    revoke_credentials(conn, master_key, tenant_id, user_id, keep_session).await?;
    // A new password supersedes pending reset / invitation links.
    let superseded = [EmailTokenPurpose::Reset, EmailTokenPurpose::Invite];
    tokens::invalidate(conn, tenant_id, user_id, &superseded).await?;
    Ok(())
}

/// Signs the user out everywhere — used by password changes and resets,
/// disabling, and explicit "revoke sessions": deletes their browser
/// sessions and revokes their refresh-token families and opaque access
/// tokens (JWTs can't be recalled; they expire). `keep_session` spares one
/// session with the refresh families started in it and their opaque tokens.
/// The ended sessions' Back-Channel Logouts are queued first.
pub async fn revoke_credentials(
    conn: &impl ConnectionTrait,
    master_key: &[u8; 32],
    tenant_id: Uuid,
    user_id: Uuid,
    keep_session: Option<Uuid>,
) -> anyhow::Result<()> {
    let ended = backchannel::Ended::User {
        user_id,
        keep: keep_session,
    };
    backchannel::queue(conn, master_key, tenant_id, ended).await?;
    // Before the sessions go: a redemption holding a request row finishes
    // first, and the DELETE below (a fresh snapshot) then sees its session.
    device_flow::deny_unredeemed(conn, tenant_id, user_id).await?;
    sessions::Entity::delete_many()
        .filter(sessions::Column::TenantId.eq(tenant_id))
        .filter(sessions::Column::UserId.eq(user_id))
        .filter(Condition::all().add_option(keep_session.map(|k| sessions::Column::Id.ne(k))))
        .exec(conn)
        .await
        .context("revoking the user's sessions")?;
    refresh_tokens::Entity::update_many()
        .col_expr(refresh_tokens::Column::RevokedAt, crate::db::now(conn))
        .filter(refresh_tokens::Column::TenantId.eq(tenant_id))
        .filter(refresh_tokens::Column::UserId.eq(user_id))
        .filter(refresh_tokens::Column::RevokedAt.is_null())
        .filter(
            Condition::all()
                .add_option(keep_session.map(|k| refresh_tokens::Column::SessionId.ne(k))),
        )
        .exec(conn)
        .await
        .context("revoking the user's refresh tokens")?;
    // Spared: opaque tokens of the families started in the kept session.
    let spared = keep_session.map(|keep| {
        Condition::any()
            .add(opaque_access_tokens::Column::FamilyId.is_null())
            .add(
                opaque_access_tokens::Column::FamilyId.not_in_subquery(
                    Query::select()
                        .column(refresh_tokens::Column::FamilyId)
                        .from(refresh_tokens::Entity)
                        .and_where(refresh_tokens::Column::TenantId.eq(tenant_id))
                        .and_where(refresh_tokens::Column::SessionId.eq(keep))
                        .to_owned(),
                ),
            )
    });
    opaque::revoke_where(
        conn,
        Condition::all()
            .add(opaque_access_tokens::Column::TenantId.eq(tenant_id))
            .add(opaque_access_tokens::Column::UserId.eq(user_id))
            .add_option(spared),
    )
    .await
    .context("revoking the user's opaque tokens")?;
    Ok(())
}

/// Deletes a user (locked `FOR UPDATE` by the caller, last-Global-Admin
/// rule checked). Sessions, tokens, memberships, roles and grants cascade;
/// the ended sessions' Back-Channel Logouts are queued first and their
/// outbox rows outlive the user.
pub async fn delete_user(
    conn: &impl ConnectionTrait,
    master_key: &[u8; 32],
    tenant_id: Uuid,
    user_id: Uuid,
) -> anyhow::Result<()> {
    let ended = backchannel::Ended::User {
        user_id,
        keep: None,
    };
    backchannel::queue(conn, master_key, tenant_id, ended).await?;
    users::Entity::delete_many()
        .filter(users::Column::TenantId.eq(tenant_id))
        .filter(users::Column::Id.eq(user_id))
        .exec(conn)
        .await
        .context("deleting the user")?;
    Ok(())
}

/// Idempotent: assigning a role the user already holds is a no-op.
pub async fn assign_directory_role(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    user_id: Uuid,
    role: DirectoryRole,
) -> Result<(), DirectoryError> {
    use directory_role_assignments::Column;
    let row = directory_role_assignments::ActiveModel {
        id: Set(Uuid::now_v7()),
        tenant_id: Set(tenant_id),
        user_id: Set(user_id),
        role: Set(role),
        ..Default::default()
    };
    directory_role_assignments::Entity::insert(row)
        .on_conflict(
            OnConflict::columns([Column::TenantId, Column::UserId, Column::Role])
                .do_nothing()
                .to_owned(),
        )
        .exec_without_returning(conn)
        .await
        .map_err(|err| {
            if violates_foreign_key(&err) {
                DirectoryError::NotFound
            } else {
                anyhow::Error::new(err)
                    .context("assigning directory role")
                    .into()
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emails_are_trimmed_and_shape_checked() {
        assert_eq!(
            normalize_email("  Ann@Example.com ").unwrap(),
            "Ann@Example.com"
        );
        for bad in [
            "",
            "ann",
            "@example.com",
            "ann@",
            "a b@example.com",
            "a@b@c",
        ] {
            assert!(normalize_email(bad).is_err(), "{bad} accepted");
        }
        assert!(normalize_email(&format!("{}@x.io", "a".repeat(250))).is_err());
        // The bounds the schema used to check (3–254), exactly.
        assert!(normalize_email(&format!("{}@x.io", "a".repeat(249))).is_ok());
        assert!(normalize_email("a@b").is_ok());
    }

    #[test]
    fn emails_with_control_characters_are_invalid() {
        for bad in ["ann\0@example.com", "ann@exa\u{7f}mple.com"] {
            let err = normalize_email(bad).unwrap_err();
            assert!(
                matches!(&err, DirectoryError::Invalid(m) if m.contains("control characters")),
                "{bad:?}: {err}"
            );
        }
    }
}
