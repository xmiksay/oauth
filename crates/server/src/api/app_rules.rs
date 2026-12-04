//! Rules shared by the app-registration endpoints: lookup, built-in
//! protection, credential protection of privileged apps, token lifetime
//! bounds and per-app object caps.

use anyhow::Context;
use entity::{applications, enums::ClientType};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, Select,
    sea_query::{Query, SelectStatement},
};
use uuid::Uuid;

use super::Caller;
use crate::{
    authz::{Access, Area},
    db::lock::{LockRows, RowLock},
    error::{AppError, AppResult},
};

/// `applications.access_token_ttl_secs` CHECK bounds.
pub const ACCESS_TTL: std::ops::RangeInclusive<i32> = 300..=86_400;
/// Refresh-token family lifetime caps (also a DB CHECK for the larger one).
/// Public clients keep refresh tokens in browsers / devices: one week.
pub const MAX_REFRESH_TTL_CONFIDENTIAL: i32 = 90 * 86_400;
pub const MAX_REFRESH_TTL_PUBLIC: i32 = 7 * 86_400;
/// Default for new public clients (the built-in SPAs' lifetime).
pub const DEFAULT_REFRESH_TTL_PUBLIC: i32 = 86_400;

pub const MAX_SECRETS: u64 = 50;
pub const MAX_SCOPES: u64 = 200;
pub const MAX_ROLES: u64 = 200;
// `roles` in ID tokens / userinfo has no overage marker: an app's roles
// always fit the claim limit of `groups`.
const _: () = assert!(MAX_ROLES <= crate::tokens::claims::MAX_GROUPS as u64);
pub const MAX_REQUIRED_PERMISSIONS: u64 = 200;

pub fn refresh_ttl(client_type: ClientType, ttl: i32) -> AppResult<()> {
    let max = match client_type {
        ClientType::Confidential => MAX_REFRESH_TTL_CONFIDENTIAL,
        ClientType::Public => MAX_REFRESH_TTL_PUBLIC,
    };
    if (1..=max).contains(&ttl) {
        Ok(())
    } else {
        Err(AppError::BadRequest(format!(
            "refresh_token_ttl_secs must be 1-{max} for this client type"
        )))
    }
}

/// 409 once an app already has `cap` objects of a kind.
pub fn ensure_below(count: u64, cap: u64, what: &str) -> AppResult<()> {
    if count < cap {
        Ok(())
    } else {
        Err(AppError::Conflict(format!(
            "an application can have at most {cap} {what}"
        )))
    }
}

/// The app `id` of the tenant, else 404.
pub async fn find_app(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    id: Uuid,
) -> AppResult<applications::Model> {
    applications::Entity::find_by_id(id)
        .filter(applications::Column::TenantId.eq(tenant_id))
        .one(conn)
        .await?
        .ok_or(AppError::NotFound)
}

/// [`find_app`] holding the row lock until the transaction ends: creates of
/// child objects serialize per app, so the per-app caps can't be overshot
/// by concurrent requests.
///
/// `FOR NO KEY UPDATE`, not `FOR UPDATE`: it still excludes every other
/// writer of the row, but not the `FOR KEY SHARE` that an insert referencing
/// the app (a code redemption's `session_clients`, refresh and access tokens)
/// takes for its FK check, so token requests for the app don't wait for the
/// locking transaction. Those requests lock their user before the app; a
/// `FOR UPDATE` held while locking a user would invert that order and
/// deadlock. (An UPDATE that changes a key column, `client_id` or
/// `identifier_uri`, still takes `FOR UPDATE` itself.)
pub async fn lock_app(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    id: Uuid,
) -> AppResult<applications::Model> {
    locked(conn.get_database_backend(), tenant_id, id)
        .one(conn)
        .await?
        .ok_or(AppError::NotFound)
}

fn locked(backend: DbBackend, tenant_id: Uuid, id: Uuid) -> Select<applications::Entity> {
    applications::Entity::find_by_id(id)
        .filter(applications::Column::TenantId.eq(tenant_id))
        .lock_rows(backend, RowLock::NoKeyUpdate)
}

/// Built-in registrations are provisioned by the server; their secrets,
/// scopes, roles and required permissions are fixed.
pub fn ensure_not_builtin(app: &applications::Model) -> AppResult<()> {
    if app.builtin {
        Err(AppError::Forbidden(
            "built-in applications can't be changed this way".into(),
        ))
    } else {
        Ok(())
    }
}

/// Authorizes an app write, then loads (and locks) the app and refuses
/// built-ins.
pub async fn writable_app(
    conn: &impl ConnectionTrait,
    caller: &Caller,
    app_id: Uuid,
) -> AppResult<applications::Model> {
    caller.require(Area::Applications, Access::Write)?;
    let app = lock_app(conn, caller.tenant_id(), app_id).await?;
    ensure_not_builtin(&app)?;
    Ok(app)
}

/// Whoever controls a client's credentials (secrets) or where its codes go
/// (redirect URIs) can act as it; its web origins decide which pages may
/// read its token responses. An app holding management-API access — an
/// app role assignment or a consent grant on the built-in API — is
/// therefore only reconfigurable by a GlobalAdmin; otherwise an
/// ApplicationAdmin could borrow its `Directory.ReadWrite.All`.
pub async fn ensure_may_manage_credentials(
    conn: &impl ConnectionTrait,
    caller: &Caller,
    app: &applications::Model,
) -> AppResult<()> {
    if caller.principal.is_global_admin() {
        return Ok(());
    }
    use entity::{app_role_assignments as ara, consent_grants as cg};
    let role = ara::Entity::find()
        .filter(ara::Column::TenantId.eq(app.tenant_id))
        .filter(ara::Column::ClientApplicationId.eq(app.id))
        .filter(ara::Column::ResourceApplicationId.in_subquery(builtin_ids(app.tenant_id)))
        .one(conn)
        .await
        .context("checking management API roles of the app")?;
    let grant = cg::Entity::find()
        .filter(cg::Column::TenantId.eq(app.tenant_id))
        .filter(cg::Column::ClientApplicationId.eq(app.id))
        .filter(cg::Column::ResourceApplicationId.in_subquery(builtin_ids(app.tenant_id)))
        .one(conn)
        .await
        .context("checking management API consent of the app")?;
    if role.is_some() || grant.is_some() {
        Err(AppError::Forbidden(
            "the app holds management API access; only a Global Admin can change its \
             credentials, redirect URIs or web origins"
                .into(),
        ))
    } else {
        Ok(())
    }
}

/// `SELECT id FROM applications WHERE tenant_id = … AND builtin`.
fn builtin_ids(tenant_id: Uuid) -> SelectStatement {
    Query::select()
        .column(applications::Column::Id)
        .from(applications::Entity)
        .and_where(applications::Column::TenantId.eq(tenant_id))
        .and_where(applications::Column::Builtin.eq(true))
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sea_orm::QueryTrait;

    #[test]
    fn apps_are_locked_without_blocking_fk_checks() {
        let sql = locked(DbBackend::Postgres, Uuid::nil(), Uuid::nil())
            .build(DbBackend::Postgres)
            .to_string();
        assert!(sql.ends_with("FOR NO KEY UPDATE"), "{sql}");
    }

    #[test]
    fn refresh_lifetimes_are_capped_per_client_type() {
        assert!(refresh_ttl(ClientType::Confidential, MAX_REFRESH_TTL_CONFIDENTIAL).is_ok());
        assert!(refresh_ttl(ClientType::Confidential, MAX_REFRESH_TTL_CONFIDENTIAL + 1).is_err());
        assert!(refresh_ttl(ClientType::Public, MAX_REFRESH_TTL_PUBLIC).is_ok());
        assert!(refresh_ttl(ClientType::Public, MAX_REFRESH_TTL_PUBLIC + 1).is_err());
        assert!(refresh_ttl(ClientType::Public, i32::MAX).is_err());
        assert!(refresh_ttl(ClientType::Confidential, 0).is_err());
    }

    #[test]
    fn caps() {
        assert!(ensure_below(49, MAX_SECRETS, "secrets").is_ok());
        assert!(matches!(
            ensure_below(50, MAX_SECRETS, "secrets"),
            Err(AppError::Conflict(_))
        ));
    }
}
