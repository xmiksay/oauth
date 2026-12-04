//! Nested groups: `/api/v1/groups/{id}/member-groups` (direct member
//! groups, add / remove), `…/member-of` (direct parent groups) and
//! `…/transitive-members` (every user reachable through nested groups, with
//! the chain of groups it comes through). Integrity and the per-tenant lock
//! live in `directory::nesting`.

use std::collections::BTreeMap;

use axum::{extract::State, http::StatusCode};
use entity::{group_members, group_nestings, groups, users};
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect, TransactionTrait,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    Caller,
    extract::{Json, Path, Query},
    groups::{find_group, view},
    guard::referenced,
    page::{self, Order, PageParams, Paged},
    users as user_api,
};
use crate::{
    app::AppState,
    audit::{EventType, Target},
    authz::{Access, Area},
    directory::nesting,
    error::{AppError, AppResult},
};

/// One page of the groups whose id `ids` (a subquery) selects.
async fn groups_page(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    ids: sea_orm::Select<group_nestings::Entity>,
    page: &PageParams,
) -> AppResult<Paged<Value>> {
    let select = groups::Entity::find()
        .filter(groups::Column::TenantId.eq(tenant_id))
        .filter(groups::Column::Id.in_subquery(sea_orm::QueryTrait::into_query(ids)));
    let page = page::fetch(
        conn,
        select,
        groups::Column::Id,
        page.parse()?,
        Order::Ascending,
        |g| g.id,
    )
    .await?;
    Ok(page.map(|g| view(&g)))
}

/// Groups that are direct members of the group.
pub async fn member_groups(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
    Query(q): Query<PageParams>,
) -> AppResult<Paged<Value>> {
    caller.require(Area::Directory, Access::Read)?;
    let tenant_id = caller.tenant_id();
    find_group(&state.db, tenant_id, id).await?;
    let ids = group_nestings::Entity::find()
        .select_only()
        .column(group_nestings::Column::MemberGroupId)
        .filter(group_nestings::Column::TenantId.eq(tenant_id))
        .filter(group_nestings::Column::GroupId.eq(id));
    groups_page(&state.db, tenant_id, ids, &q).await
}

/// Groups the group is a direct member of.
pub async fn member_of(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
    Query(q): Query<PageParams>,
) -> AppResult<Paged<Value>> {
    caller.require(Area::Directory, Access::Read)?;
    let tenant_id = caller.tenant_id();
    find_group(&state.db, tenant_id, id).await?;
    let ids = group_nestings::Entity::find()
        .select_only()
        .column(group_nestings::Column::GroupId)
        .filter(group_nestings::Column::TenantId.eq(tenant_id))
        .filter(group_nestings::Column::MemberGroupId.eq(id));
    groups_page(&state.db, tenant_id, ids, &q).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddMemberGroup {
    group_id: Uuid,
}

pub async fn add_member_group(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
    Json(body): Json<AddMemberGroup>,
) -> AppResult<StatusCode> {
    caller.require(Area::Directory, Access::Write)?;
    let tenant_id = caller.tenant_id();
    let txn = state.db.begin().await?;
    // First, before any row lock (`directory::nesting`).
    nesting::lock(&txn, tenant_id).await?;
    find_group(&txn, tenant_id, id).await?;
    let member = referenced(find_group(&txn, tenant_id, body.group_id).await, "group")?;
    if !nesting::insert_edge(&txn, tenant_id, id, member.id, false).await? {
        return Err(AppError::Conflict(
            "the group is already a member of this group".into(),
        ));
    }
    caller
        .audit(
            &txn,
            EventType::GroupMemberGroupAdd,
            Some(Target::Group(id)),
            json!({ "group_id": member.id, "display_name": member.display_name }),
        )
        .await?;
    txn.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn remove_member_group(
    State(state): State<AppState>,
    caller: Caller,
    Path((id, member_id)): Path<(Uuid, Uuid)>,
) -> AppResult<StatusCode> {
    caller.require(Area::Directory, Access::Write)?;
    let tenant_id = caller.tenant_id();
    let txn = state.db.begin().await?;
    let removed = group_nestings::Entity::delete_many()
        .filter(group_nestings::Column::TenantId.eq(tenant_id))
        .filter(group_nestings::Column::GroupId.eq(id))
        .filter(group_nestings::Column::MemberGroupId.eq(member_id))
        .exec(&txn)
        .await?;
    if removed.rows_affected == 0 {
        return Err(AppError::NotFound);
    }
    caller
        .audit(
            &txn,
            EventType::GroupMemberGroupRemove,
            Some(Target::Group(id)),
            json!({ "group_id": member_id }),
        )
        .await?;
    txn.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Every user in the group directly or through its member groups, by user
/// id, each with `path`: the shortest chain of groups from this one down to
/// the group the user is directly in (`[this group]` for a direct member).
pub async fn transitive_members(
    State(state): State<AppState>,
    caller: Caller,
    Path(id): Path<Uuid>,
    Query(q): Query<PageParams>,
) -> AppResult<Paged<Value>> {
    caller.require(Area::Directory, Access::Read)?;
    let conn = &state.db;
    let tenant_id = caller.tenant_id();
    find_group(conn, tenant_id, id).await?;
    let edges = nesting::edges_below(conn, tenant_id, id).await?;
    let paths = nesting::shortest_paths(id, &edges);
    let group_ids: Vec<Uuid> = paths.keys().copied().collect();
    let member_ids = group_members::Entity::find()
        .select_only()
        .column(group_members::Column::UserId)
        .filter(group_members::Column::TenantId.eq(tenant_id))
        .filter(group_members::Column::GroupId.is_in(group_ids.clone()));
    let select = users::Entity::find()
        .filter(users::Column::TenantId.eq(tenant_id))
        .filter(users::Column::Id.in_subquery(sea_orm::QueryTrait::into_query(member_ids)));
    let page = page::fetch(
        conn,
        select,
        users::Column::Id,
        q.parse()?,
        Order::Ascending,
        |u| u.id,
    )
    .await?;
    let user_ids: Vec<Uuid> = page.items.iter().map(|u| u.id).collect();
    let direct = group_members::Entity::find()
        .filter(group_members::Column::TenantId.eq(tenant_id))
        .filter(group_members::Column::UserId.is_in(user_ids))
        .filter(group_members::Column::GroupId.is_in(group_ids.clone()))
        .all(conn)
        .await?;
    let names: BTreeMap<Uuid, String> = groups::Entity::find()
        .filter(groups::Column::TenantId.eq(tenant_id))
        .filter(groups::Column::Id.is_in(group_ids))
        .all(conn)
        .await?
        .into_iter()
        .map(|g| (g.id, g.display_name))
        .collect();
    Ok(page.map(|user| {
        let path = direct
            .iter()
            .filter(|m| m.user_id == user.id)
            .filter_map(|m| paths.get(&m.group_id))
            .min_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        let path: Vec<Value> = path
            .into_iter()
            .flatten()
            .map(|g| json!({ "id": g, "display_name": names.get(g) }))
            .collect();
        let mut item = user_api::view(&user);
        if let Some(obj) = item.as_object_mut() {
            obj.insert("path".into(), path.into());
        }
        item
    }))
}
