//! Guards that need the database: administrator protection and the
//! last-Global-Admin rule.

use anyhow::Context;
use entity::{directory_role_assignments, enums::DirectoryRole, users};
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter, QuerySelect,
};
use uuid::Uuid;

use super::auth::{Caller, directory_roles};
use crate::{
    authz,
    db::{
        self,
        lock::{LockRows, RowLock},
    },
    error::{AppError, AppResult},
};

/// The user `id` of the caller's tenant, else 404.
pub async fn find_user(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    id: Uuid,
) -> AppResult<users::Model> {
    users::Entity::find_by_id(id)
        .filter(users::Column::TenantId.eq(tenant_id))
        .one(conn)
        .await?
        .ok_or(AppError::NotFound)
}

/// [`find_user`] holding the row lock until the transaction ends: role
/// checks on the user (administrator protection) and role assignments to
/// them serialize, so a check can't pass on roles that change meanwhile.
pub async fn lock_user(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    id: Uuid,
) -> AppResult<users::Model> {
    users::Entity::find_by_id(id)
        .filter(users::Column::TenantId.eq(tenant_id))
        .lock_rows(conn.get_database_backend(), RowLock::Update)
        .one(conn)
        .await?
        .ok_or(AppError::NotFound)
}

/// An object named in a request BODY that doesn't exist is a 400 (the URL
/// itself was fine); objects in the path are 404s.
pub fn referenced<T>(result: AppResult<T>, what: &str) -> AppResult<T> {
    result.map_err(|err| match err {
        AppError::NotFound => AppError::BadRequest(format!("{what} not found")),
        other => other,
    })
}

/// A unique violation becomes 409 with `msg`; anything else stays a 500.
pub fn conflict_on_unique(err: sea_orm::DbErr, msg: &str) -> AppError {
    if crate::directory::violates_any_unique(&err) {
        AppError::Conflict(msg.to_owned())
    } else {
        err.into()
    }
}

/// 403 unless the caller may modify `user_id` (`authz::can_modify_user`).
pub async fn ensure_can_modify_user(
    conn: &impl ConnectionTrait,
    caller: &Caller,
    user_id: Uuid,
) -> AppResult<()> {
    lock_user(conn, caller.tenant_id(), user_id).await?;
    let roles = directory_roles(conn, caller.tenant_id(), user_id).await?;
    if authz::can_modify_user(&caller.principal, &roles) {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "only a Global Admin can modify an administrator".into(),
        ))
    }
}

/// Call inside the transaction that is about to remove `user_id`'s
/// effective GlobalAdmin role (unassign, disable, delete): 409 if no other
/// enabled Global Admin would remain. A per-tenant lock (`global-admins:`) makes
/// concurrent removals serialize, so two admins can't demote each other at
/// once and leave the tenant without one.
pub async fn ensure_not_last_global_admin(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    user_id: Uuid,
) -> AppResult<()> {
    db::locks::take(conn, &db::locks::per_tenant("global-admins", tenant_id))
        .await
        .context("taking the global admin lock")?;
    let admins: Vec<Uuid> = directory_role_assignments::Entity::find()
        .select_only()
        .column(directory_role_assignments::Column::UserId)
        .filter(directory_role_assignments::Column::TenantId.eq(tenant_id))
        .filter(directory_role_assignments::Column::Role.eq(DirectoryRole::GlobalAdmin))
        .into_tuple()
        .all(conn)
        .await
        .context("loading global admins")?;
    if !admins.contains(&user_id) {
        return Ok(());
    }
    let others = users::Entity::find()
        .filter(users::Column::TenantId.eq(tenant_id))
        .filter(users::Column::Id.is_in(admins.into_iter().filter(|id| *id != user_id)))
        .filter(users::Column::Disabled.eq(false))
        .count(conn)
        .await
        .context("counting global admins")?;
    if others == 0 {
        return Err(AppError::Conflict(
            "the tenant's last enabled Global Admin cannot be removed, disabled or deleted".into(),
        ));
    }
    Ok(())
}
