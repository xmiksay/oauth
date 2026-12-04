//! `…/applications/{id}/scopes`: the delegated permissions an app exposes.
//! A `value` is immutable once created (grants and tokens refer to it by
//! name; the same holds for app roles in `apps_roles`).

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use entity::{StringList, app_scopes, applications, consent_grants};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    Caller,
    app_rules::{MAX_SCOPES, ensure_below, find_app, writable_app},
    extract::{Json, Path},
    guard::conflict_on_unique,
    set_changed, ts, validate,
};
use crate::db::lock::{LockRows, RowLock};
use crate::{
    app::AppState,
    audit::{EventType, Target},
    authz::{Access, Area},
    error::{AppError, AppResult},
    tokens::refresh,
};

fn scope_view(s: &app_scopes::Model) -> Value {
    json!({
        "id": s.id,
        "value": s.value,
        "description": s.description,
        "admin_consent_required": s.admin_consent_required,
        "managed": s.managed,
        "created_at": ts(&s.created_at),
    })
}

pub async fn list_scopes(
    State(state): State<AppState>,
    caller: Caller,
    Path(app_id): Path<Uuid>,
) -> AppResult<axum::Json<Value>> {
    caller.require(Area::Applications, Access::Read)?;
    let app = find_app(&state.db, caller.tenant_id(), app_id).await?;
    let items: Vec<Value> = app_scopes::Entity::find()
        .filter(app_scopes::Column::ApplicationId.eq(app.id))
        .order_by_asc(app_scopes::Column::Id)
        .all(&state.db)
        .await?
        .iter()
        .map(scope_view)
        .collect();
    Ok(axum::Json(json!({ "items": items })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeBody {
    value: Option<String>,
    description: Option<String>,
    admin_consent_required: Option<bool>,
}

pub async fn create_scope(
    State(state): State<AppState>,
    caller: Caller,
    Path(app_id): Path<Uuid>,
    Json(body): Json<ScopeBody>,
) -> AppResult<Response> {
    caller.require(Area::Applications, Access::Write)?;
    let value = body
        .value
        .ok_or_else(|| AppError::BadRequest("value is required".into()))?;
    validate::scope_value(&value)?;
    let description = validate::opt_description(body.description.as_deref())?.unwrap_or_default();
    let txn = crate::db::begin(&state.db).await?;
    let app = writable_app(&txn, &caller, app_id).await?;
    let admin = body.admin_consent_required.unwrap_or(false);
    let scope = insert_scope(&txn, &app, value, description, admin, false).await?;
    let details = json!({ "scope_id": scope.id, "value": scope.value });
    let target = Some(Target::Application(app.id));
    caller
        .audit(&txn, EventType::ApplicationScopeAdd, target, details)
        .await?;
    txn.commit().await?;
    Ok((StatusCode::CREATED, axum::Json(scope_view(&scope))).into_response())
}

async fn find_scope(
    conn: &impl ConnectionTrait,
    app_id: Uuid,
    id: Uuid,
) -> AppResult<app_scopes::Model> {
    app_scopes::Entity::find_by_id(id)
        .filter(app_scopes::Column::ApplicationId.eq(app_id))
        .one(conn)
        .await?
        .ok_or(AppError::NotFound)
}

pub async fn update_scope(
    State(state): State<AppState>,
    caller: Caller,
    Path((app_id, scope_id)): Path<(Uuid, Uuid)>,
    Json(body): Json<ScopeBody>,
) -> AppResult<axum::Json<Value>> {
    caller.require(Area::Applications, Access::Write)?;
    if body.value.is_some() {
        return Err(AppError::BadRequest(
            "a scope's value can't be changed".into(),
        ));
    }
    let description = body
        .description
        .as_deref()
        .map(validate::description)
        .transpose()?;
    let txn = crate::db::begin(&state.db).await?;
    let app = writable_app(&txn, &caller, app_id).await?;
    let scope = find_scope(&txn, app.id, scope_id).await?;
    let mut row: app_scopes::ActiveModel = scope.clone().into();
    if update_scope_fields(&mut row, description, body.admin_consent_required).is_empty() {
        return Ok(axum::Json(scope_view(&scope)));
    }
    let scope = row.update(&txn).await?;
    let details = json!({ "scope_id": scope.id, "value": scope.value });
    let target = Some(Target::Application(app.id));
    caller
        .audit(&txn, EventType::ApplicationScopeUpdate, target, details)
        .await?;
    txn.commit().await?;
    Ok(axum::Json(scope_view(&scope)))
}

/// Deletes the scope, the required permissions naming it (FK cascade), its
/// value from existing consent grants of the app, and revokes the refresh
/// families (with their opaque access tokens) whose grant held it.
pub async fn remove_scope(
    State(state): State<AppState>,
    caller: Caller,
    Path((app_id, scope_id)): Path<(Uuid, Uuid)>,
) -> AppResult<StatusCode> {
    caller.require(Area::Applications, Access::Write)?;
    let txn = crate::db::begin(&state.db).await?;
    let app = writable_app(&txn, &caller, app_id).await?;
    let scope = find_scope(&txn, app.id, scope_id).await?;
    delete_scope(&txn, &app, &scope).await?;
    refresh::revoke_by_scope(&txn, app.tenant_id, app.id, &scope.value).await?;
    let details = json!({ "scope_id": scope.id, "value": scope.value });
    let target = Some(Target::Application(app.id));
    caller
        .audit(&txn, EventType::ApplicationScopeRemove, target, details)
        .await?;
    txn.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Inserts a validated scope under the per-app cap (`managed`: created by
/// `oauth apply`).
pub(crate) async fn insert_scope(
    conn: &impl ConnectionTrait,
    app: &applications::Model,
    value: String,
    description: String,
    admin_consent_required: bool,
    managed: bool,
) -> AppResult<app_scopes::Model> {
    let existing = app_scopes::Entity::find()
        .filter(app_scopes::Column::ApplicationId.eq(app.id))
        .count(conn)
        .await?;
    ensure_below(existing, MAX_SCOPES, "scopes")?;
    let row = app_scopes::ActiveModel {
        id: Set(Uuid::now_v7()),
        tenant_id: Set(app.tenant_id),
        application_id: Set(app.id),
        value: Set(value),
        description: Set(description),
        admin_consent_required: Set(admin_consent_required),
        managed: Set(managed),
        ..Default::default()
    };
    app_scopes::Entity::insert(row)
        .exec_with_returning(conn)
        .await
        .map_err(|e| conflict_on_unique(e, "the app already exposes a scope with this value"))
}

/// Sets the given (validated) fields that differ; returns their names.
pub(crate) fn update_scope_fields(
    row: &mut app_scopes::ActiveModel,
    description: Option<String>,
    admin_consent_required: Option<bool>,
) -> Vec<&'static str> {
    let mut fields = Vec::new();
    if let Some(d) = description
        && set_changed(&mut row.description, d)
    {
        fields.push("description");
    }
    if let Some(admin) = admin_consent_required
        && set_changed(&mut row.admin_consent_required, admin)
    {
        fields.push("admin_consent_required");
    }
    fields
}

/// Deletes the scope and drops it from consent grants. The caller then
/// revokes the tokens carrying it (`refresh::revoke_by_scope`), after its
/// last consent write: a multi-resource refresh holds a consent row
/// `FOR SHARE` before it locks its token, so a writer holding a token row
/// while it waits for a consent row would deadlock with it (global order
/// consent → tokens). The affected grants are locked in id order, as the
/// refresh locks its own (`consent::granted_scopes_for_share`). Returns the
/// ids of the grants it rewrote.
pub(crate) async fn delete_scope(
    conn: &impl ConnectionTrait,
    app: &applications::Model,
    scope: &app_scopes::Model,
) -> AppResult<Vec<Uuid>> {
    app_scopes::Entity::delete_by_id(scope.id)
        .exec(conn)
        .await?;
    // The scope lists are JSON, so the resource's grants are locked (all of
    // them, in id order) and filtered here.
    let grants = consent_grants::Entity::find()
        .filter(consent_grants::Column::TenantId.eq(app.tenant_id))
        .filter(consent_grants::Column::ResourceApplicationId.eq(app.id))
        .order_by_asc(consent_grants::Column::Id)
        .lock_rows(conn.get_database_backend(), RowLock::Update)
        .all(conn)
        .await?;
    let now = chrono::Utc::now().fixed_offset();
    let mut rewritten = Vec::new();
    for grant in grants {
        let Some(scopes) = without(&grant.scopes, &scope.value) else {
            continue;
        };
        let id = grant.id;
        let mut row: consent_grants::ActiveModel = grant.into();
        row.scopes = Set(scopes);
        row.updated_at = Set(now);
        row.update(conn).await?;
        rewritten.push(id);
    }
    Ok(rewritten)
}

/// `scopes` without every `value`, or `None` if it has none.
fn without(scopes: &[String], value: &str) -> Option<StringList> {
    scopes
        .iter()
        .any(|s| s == value)
        .then(|| scopes.iter().filter(|s| *s != value).cloned().collect())
}

#[cfg(test)]
mod tests {
    use super::without;

    fn list(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn without_drops_every_occurrence_and_keeps_order() {
        let got = without(&list(&["openid", "read", "write", "read"]), "read");
        assert_eq!(got.map(|l| l.into_vec()), Some(list(&["openid", "write"])));
    }

    #[test]
    fn without_skips_grants_lacking_the_scope() {
        assert_eq!(without(&list(&["openid", "write"]), "read"), None);
        assert_eq!(without(&[], "read"), None);
    }
}
