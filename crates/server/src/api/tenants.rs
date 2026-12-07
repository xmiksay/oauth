//! `/api/v1/tenants[/{slug}]` on the system tenant's host — Global Admins of
//! the system tenant only (delegated tokens of the `system` tenant; app-only
//! tokens never manage tenants) — and `/api/v1/settings` on any tenant host
//! for that tenant's own admins.

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use entity::{
    enums::{DirectoryRole, MfaPolicy, TenantPlacement},
    tenants,
};
use sea_orm::{
    ActiveEnum, ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, EntityTrait,
    QueryFilter,
};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{
    Caller,
    auth::SystemAdmin,
    extract::{Json, Path, Query},
    page::{self, Order, PageParams, Paged},
    search, set_changed, ts,
};
use crate::{
    app::AppState,
    audit::{EventType, Target},
    authz::{Access, Area},
    config::Config,
    db::lock::{LockRows, RowLock},
    directory::{
        self, NewTenant, NewUser, TenantAddress, display_name, normalize_email, password, slug,
    },
    error::{AppError, AppResult},
};

/// Bounds for `audit_retention_days` (the DB only requires > 0). The floor
/// keeps a tenant admin from erasing recent history by shrinking retention.
const RETENTION_DAYS: std::ops::RangeInclusive<i32> = 30..=3650;

pub fn view(config: &Config, t: &tenants::Model) -> Value {
    json!({
        "id": t.id,
        "slug": t.slug,
        "placement": t.placement.to_value(),
        "origin": config.tenant_origin(t),
        "base_url": config.tenant_base_url(t),
        "host": t.host,
        "display_name": t.display_name,
        "is_system": t.is_system,
        "disabled": t.disabled,
        "audit_retention_days": t.audit_retention_days,
        "mfa_policy": t.mfa_policy.to_value(),
        "logout_revokes_refresh_tokens": t.logout_revokes_refresh_tokens,
        "allow_non_expiring_secrets": t.allow_non_expiring_secrets,
        "created_at": ts(&t.created_at),
        "updated_at": ts(&t.updated_at),
    })
}

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(flatten)]
    page: PageParams,
    search: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    _admin: SystemAdmin,
    Query(q): Query<ListQuery>,
) -> AppResult<Paged<Value>> {
    let mut select = tenants::Entity::find();
    if let Some(cond) = search(
        q.search.as_deref(),
        &[tenants::Column::Slug, tenants::Column::DisplayName],
    )? {
        select = select.filter(cond);
    }
    let page = page::fetch(
        &state.db,
        select,
        tenants::Column::Id,
        q.page.parse()?,
        Order::Ascending,
        |t| t.id,
    )
    .await?;
    Ok(page.map(|t| view(&state.config, &t)))
}

/// The tenant a path names (404 for a malformed slug too), optionally
/// row-locked.
pub(super) async fn by_slug(
    conn: &impl ConnectionTrait,
    slug: &str,
    lock: Option<RowLock>,
) -> AppResult<tenants::Model> {
    if slug::validate_format(slug).is_err() {
        return Err(AppError::NotFound);
    }
    let mut find = tenants::Entity::find().filter(tenants::Column::Slug.eq(slug));
    if let Some(lock) = lock {
        find = find.lock_rows(conn.get_database_backend(), lock);
    }
    find.one(conn).await?.ok_or(AppError::NotFound)
}

pub async fn get(
    State(state): State<AppState>,
    _admin: SystemAdmin,
    Path(slug): Path<String>,
) -> AppResult<axum::Json<Value>> {
    Ok(axum::Json(view(
        &state.config,
        &by_slug(&state.db, &slug, None).await?,
    )))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTenant {
    slug: String,
    display_name: String,
    admin_email: String,
    admin_display_name: Option<String>,
    /// `subdomain` (default), `apex_realm`, `custom` or `custom_realm`;
    /// fixed once created.
    placement: Option<String>,
    /// The custom host, with (and only with) a `custom*` placement.
    host: Option<String>,
}

/// Creates the tenant (keys, built-in apps) and its first Global Admin with
/// a one-time password — all in one transaction.
pub async fn create(
    State(state): State<AppState>,
    SystemAdmin(caller): SystemAdmin,
    Json(body): Json<CreateTenant>,
) -> AppResult<Response> {
    // Validate before the slow key generation.
    slug::validate(&body.slug, &state.config.system_tenant_slug)?;
    let placement = match body.placement.as_deref() {
        Some(raw) => directory::parse_placement(raw)?,
        None => TenantPlacement::Subdomain,
    };
    let address = TenantAddress::new(&state.config.public_url, placement, body.host.as_deref())?;
    directory::ensure_slug_not_retired(&state.db, &body.slug).await?;
    display_name(&body.display_name, "tenant")?;
    let email = normalize_email(&body.admin_email)?;
    let admin_name = body
        .admin_display_name
        .as_deref()
        .unwrap_or("Administrator");
    display_name(admin_name, "user")?;

    let keys = directory::generate_tenant_keys().await?;
    let one_time = Zeroizing::new(password::generate_one_time()?);
    let txn = crate::db::begin(&state.db).await?;
    let new = NewTenant {
        slug: &body.slug,
        display_name: &body.display_name,
    };
    let tenant = directory::insert_tenant(&txn, &state.config, new, &address, &keys).await?;
    let admin = directory::create_user(
        &txn,
        tenant.id,
        NewUser {
            email: &email,
            display_name: admin_name,
            password: Some(&one_time),
            must_change_password: true,
            email_verified: false,
            disabled: false,
        },
    )
    .await?;
    directory::assign_directory_role(&txn, tenant.id, admin.id, DirectoryRole::GlobalAdmin).await?;
    let details = json!({
        "slug": tenant.slug,
        "placement": tenant.placement.to_value(),
        "host": tenant.host,
        "admin_user_id": admin.id,
    });
    caller
        .audit(
            &txn,
            EventType::TenantCreate,
            Some(Target::Tenant(tenant.id)),
            details,
        )
        .await?;
    txn.commit().await?;
    let body = json!({
        "tenant": view(&state.config, &tenant),
        "admin": { "id": admin.id, "email": admin.email },
        "one_time_password": one_time.as_str(),
    });
    Ok((StatusCode::CREATED, axum::Json(body)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateTenant {
    display_name: Option<String>,
    disabled: Option<bool>,
    audit_retention_days: Option<i32>,
    mfa_policy: Option<String>,
    logout_revokes_refresh_tokens: Option<bool>,
    allow_non_expiring_secrets: Option<bool>,
}

/// Validates and stores the changes on `txn` (locking the tenant there),
/// auditing them as `caller`.
async fn save(
    txn: &impl ConnectionTrait,
    caller: &Caller,
    slug: &str,
    body: &UpdateTenant,
) -> AppResult<tenants::Model> {
    // Locked: the startup `APEX_TENANT` adoption's UPDATE re-checks
    // `disabled`, so a concurrent disable either sees the adopted placement
    // (403 below) or commits first and the adoption matches nothing (refused).
    let tenant = by_slug(txn, slug, Some(RowLock::NoKeyUpdate)).await?;
    if body.disabled == Some(true) {
        if tenant.is_system {
            return Err(AppError::Forbidden(
                "the system tenant cannot be disabled".into(),
            ));
        }
        // The apex would serve nothing (placements are fixed, so no other
        // tenant can take it over).
        if tenant.placement == TenantPlacement::Apex {
            return Err(AppError::Forbidden(
                "the apex tenant cannot be disabled".into(),
            ));
        }
    }
    let mut row: tenants::ActiveModel = tenant.clone().into();
    let mut fields = Vec::new();
    if let Some(name) = &body.display_name
        && set_changed(&mut row.display_name, display_name(name, "tenant")?)
    {
        fields.push("display_name");
    }
    if let Some(disabled) = body.disabled
        && set_changed(&mut row.disabled, disabled)
    {
        fields.push("disabled");
    }
    if let Some(days) = body.audit_retention_days {
        if !RETENTION_DAYS.contains(&days) {
            return Err(AppError::BadRequest(format!(
                "audit_retention_days must be {}-{}",
                RETENTION_DAYS.start(),
                RETENTION_DAYS.end()
            )));
        }
        if set_changed(&mut row.audit_retention_days, days) {
            fields.push("audit_retention_days");
        }
    }
    if let Some(raw) = &body.mfa_policy {
        let policy = MfaPolicy::try_from_value(raw).map_err(|_| {
            AppError::BadRequest("mfa_policy must be one of: optional, required".into())
        })?;
        if set_changed(&mut row.mfa_policy, policy) {
            fields.push("mfa_policy");
        }
    }
    if let Some(revokes) = body.logout_revokes_refresh_tokens
        && set_changed(&mut row.logout_revokes_refresh_tokens, revokes)
    {
        fields.push("logout_revokes_refresh_tokens");
    }
    if let Some(allow) = body.allow_non_expiring_secrets
        && set_changed(&mut row.allow_non_expiring_secrets, allow)
    {
        fields.push("allow_non_expiring_secrets");
    }
    if fields.is_empty() {
        return Ok(tenant);
    }
    row.updated_at = Set(chrono::Utc::now().fixed_offset());
    let updated = row.update(txn).await?;
    let details = json!({ "slug": updated.slug, "fields": fields, "disabled": updated.disabled });
    let target = Some(Target::Tenant(updated.id));
    caller
        .audit(txn, EventType::TenantUpdate, target, details.clone())
        .await?;
    // A system admin changing another tenant: that tenant's admins see it in
    // their own log too.
    if updated.id != caller.tenant_id() {
        caller
            .audit_in(txn, updated.id, EventType::TenantUpdate, target, details)
            .await?;
    }
    Ok(updated)
}

/// Rename, disable / enable, retention, MFA policy, logout revocation,
/// non-expiring secrets. Disabling makes the tenant 404
/// everywhere (sign-in, tokens, management API).
pub async fn update(
    State(state): State<AppState>,
    SystemAdmin(caller): SystemAdmin,
    Path(slug): Path<String>,
    Json(body): Json<UpdateTenant>,
) -> AppResult<axum::Json<Value>> {
    if body.disabled == Some(false) {
        // Startup refuses enabled tenants whose slug or custom host fails
        // today's rules, so enabling one would stop every new replica.
        let tenant = by_slug(&state.db, &slug, None).await?;
        if !tenant.is_system {
            if slug::validate(&tenant.slug, &state.config.system_tenant_slug).is_err() {
                return Err(AppError::BadRequest(format!(
                    "tenant slug `{}` is no longer a valid host name; the tenant can't be re-enabled",
                    tenant.slug
                )));
            }
            // Keeps the shared "reserved" wording that create and the docs use.
            directory::ensure_slug_not_retired(&state.db, &tenant.slug).await?;
        }
        let host = tenant.host.as_deref();
        if !directory::host_still_valid(&state.config.public_url, tenant.placement, host) {
            return Err(AppError::BadRequest(format!(
                "tenant host `{}` is now PUBLIC_URL's host or under it; \
                 the tenant can't be re-enabled",
                host.unwrap_or_default()
            )));
        }
    }
    let txn = crate::db::begin(&state.db).await?;
    let updated = save(&txn, &caller, &slug, &body).await?;
    txn.commit().await?;
    Ok(axum::Json(view(&state.config, &updated)))
}

/// `GET /api/v1/settings`: the caller's own tenant (any directory
/// role or app with read access).
pub async fn get_settings(
    State(state): State<AppState>,
    caller: Caller,
) -> AppResult<axum::Json<Value>> {
    caller.require(Area::Directory, Access::Read)?;
    Ok(axum::Json(view(&state.config, &caller.tenant)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    display_name: Option<String>,
    audit_retention_days: Option<i32>,
    mfa_policy: Option<String>,
    logout_revokes_refresh_tokens: Option<bool>,
    allow_non_expiring_secrets: Option<bool>,
}

/// `PATCH /api/v1/settings`: a tenant's own Global Admin renames it,
/// sets its audit retention, MFA policy, logout revocation or non-expiring
/// secret policy (creating, disabling and enabling tenants
/// stay with the system tenant's admins).
pub async fn update_settings(
    State(state): State<AppState>,
    caller: Caller,
    Json(body): Json<Settings>,
) -> AppResult<axum::Json<Value>> {
    caller.require_global_admin("change tenant settings")?;
    let body = UpdateTenant {
        display_name: body.display_name,
        disabled: None,
        audit_retention_days: body.audit_retention_days,
        mfa_policy: body.mfa_policy,
        logout_revokes_refresh_tokens: body.logout_revokes_refresh_tokens,
        allow_non_expiring_secrets: body.allow_non_expiring_secrets,
    };
    let txn = crate::db::begin(&state.db).await?;
    let updated = save(&txn, &caller, &caller.tenant.slug, &body).await?;
    txn.commit().await?;
    Ok(axum::Json(view(&state.config, &updated)))
}
