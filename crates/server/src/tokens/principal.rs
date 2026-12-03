//! Directory facts that become claims: group memberships and app roles.

use anyhow::Context;
use entity::{
    app_role_assignments, app_roles, applications,
    enums::{GroupsClaimFormat, IdTokenGroups, IdTokenRoles, member_type},
    group_members, groups,
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, sea_query::Condition,
};
use uuid::Uuid;

use super::claims::MAX_GROUPS;

pub async fn user_groups(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    user_id: Uuid,
) -> anyhow::Result<Vec<Uuid>> {
    Ok(group_members::Entity::find()
        .filter(group_members::Column::TenantId.eq(tenant_id))
        .filter(group_members::Column::UserId.eq(user_id))
        .order_by_asc(group_members::Column::GroupId)
        .all(conn)
        .await
        .context("loading group memberships")?
        .into_iter()
        .map(|m| m.group_id)
        .collect())
}

/// Values of the `groups` claim for the resource's `groups_claim_format`.
/// Above [`MAX_GROUPS`] the claim becomes the overage flag whatever the
/// format, so names aren't loaded then (only the count matters).
pub async fn group_claim_values(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    groups: &[Uuid],
    format: GroupsClaimFormat,
) -> anyhow::Result<Vec<String>> {
    if format == GroupsClaimFormat::Id || groups.len() > MAX_GROUPS || groups.is_empty() {
        return Ok(groups.iter().map(Uuid::to_string).collect());
    }
    Ok(groups::Entity::find()
        .filter(groups::Column::TenantId.eq(tenant_id))
        .filter(groups::Column::Id.is_in(groups.to_vec()))
        .order_by_asc(groups::Column::Id)
        .all(conn)
        .await
        .context("loading group names")?
        .into_iter()
        .map(|g| g.display_name)
        .collect())
}

/// The `groups` claim of `client`'s ID tokens and userinfo responses:
/// which groups its `id_token_groups` picks, rendered in its
/// `groups_claim_format`. Empty (no claim) for `none`.
pub async fn id_token_group_values(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    client: &applications::Model,
    groups: &[Uuid],
) -> anyhow::Result<Vec<String>> {
    let picked = match client.id_token_groups {
        IdTokenGroups::None => return Ok(Vec::new()),
        IdTokenGroups::All => groups.to_vec(),
        IdTokenGroups::Assigned => assigned_groups(conn, tenant_id, client.id, groups).await?,
    };
    group_claim_values(conn, tenant_id, &picked, client.groups_claim_format).await
}

/// The `roles` claim of `client`'s ID tokens and userinfo responses: the
/// client's own user roles assigned to the user (directly or via one of
/// `groups`), as in access tokens for it. Empty (no claim) for `none`.
pub async fn id_token_role_values(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    client: &applications::Model,
    user_id: Uuid,
    groups: &[Uuid],
) -> anyhow::Result<Vec<String>> {
    match client.id_token_roles {
        IdTokenRoles::None => Ok(Vec::new()),
        IdTokenRoles::Assigned => user_roles(conn, tenant_id, client.id, user_id, groups).await,
    }
}

/// The groups among `groups` holding one of `app_id`'s roles. Only roles
/// open to users count (the set that becomes `roles`, and that "assignment
/// required" checks).
async fn assigned_groups(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    app_id: Uuid,
    groups: &[Uuid],
) -> anyhow::Result<Vec<Uuid>> {
    if groups.is_empty() {
        return Ok(Vec::new());
    }
    let assignments = app_role_assignments::Entity::find()
        .filter(app_role_assignments::Column::TenantId.eq(tenant_id))
        .filter(app_role_assignments::Column::ResourceApplicationId.eq(app_id))
        .filter(app_role_assignments::Column::GroupId.is_in(groups.to_vec()))
        .all(conn)
        .await
        .context("loading group role assignments")?;
    if assignments.is_empty() {
        return Ok(Vec::new());
    }
    let user_roles: Vec<Uuid> = app_roles::Entity::find()
        .filter(app_roles::Column::ApplicationId.eq(app_id))
        .all(conn)
        .await
        .context("loading app roles")?
        .into_iter()
        .filter(|r| {
            r.allowed_member_types
                .iter()
                .any(|m| m == member_type::USER)
        })
        .map(|r| r.id)
        .collect();
    let mut out: Vec<Uuid> = assignments
        .into_iter()
        .filter(|a| user_roles.contains(&a.app_role_id))
        .filter_map(|a| a.group_id)
        .collect();
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Roles of `resource_id` assigned to the user directly or via a group
/// (only roles whose `allowed_member_types` include `user`).
pub async fn user_roles(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    resource_id: Uuid,
    user_id: Uuid,
    groups: &[Uuid],
) -> anyhow::Result<Vec<String>> {
    let mut principal = Condition::any().add(app_role_assignments::Column::UserId.eq(user_id));
    if !groups.is_empty() {
        principal = principal.add(app_role_assignments::Column::GroupId.is_in(groups.to_vec()));
    }
    roles_where(conn, tenant_id, resource_id, principal, member_type::USER).await
}

/// Application permissions of `resource_id` granted to the client app.
pub async fn app_roles(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    resource_id: Uuid,
    client_app_id: Uuid,
) -> anyhow::Result<Vec<String>> {
    let principal =
        Condition::all().add(app_role_assignments::Column::ClientApplicationId.eq(client_app_id));
    roles_where(
        conn,
        tenant_id,
        resource_id,
        principal,
        member_type::APPLICATION,
    )
    .await
}

/// Assigned roles, minus any whose `allowed_member_types` exclude the
/// principal kind (an assignment that slipped past validation never turns
/// into a claim of the wrong kind).
async fn roles_where(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    resource_id: Uuid,
    principal: Condition,
    member: &str,
) -> anyhow::Result<Vec<String>> {
    let role_ids: Vec<Uuid> = app_role_assignments::Entity::find()
        .filter(app_role_assignments::Column::TenantId.eq(tenant_id))
        .filter(app_role_assignments::Column::ResourceApplicationId.eq(resource_id))
        .filter(principal)
        .all(conn)
        .await
        .context("loading app role assignments")?
        .into_iter()
        .map(|a| a.app_role_id)
        .collect();
    if role_ids.is_empty() {
        return Ok(Vec::new());
    }
    Ok(app_roles::Entity::find()
        .filter(app_roles::Column::ApplicationId.eq(resource_id))
        .filter(app_roles::Column::Id.is_in(role_ids))
        .order_by_asc(app_roles::Column::Value)
        .all(conn)
        .await
        .context("loading app roles")?
        .into_iter()
        .filter(|r| r.allowed_member_types.iter().any(|m| m == member))
        .map(|r| r.value)
        .collect())
}
