//! Member groups of declared groups (`members: [{ group: <name> }]`).
//! Listed ones become managed edges (adopting an existing one); managed
//! edges the file no longer lists are deleted. Edges are added through
//! `directory::nesting::insert_edge` (cycle and depth checks) under the
//! tenant's nesting lock, which `provision::run` takes before any row lock
//! when the file lists a member group.

use anyhow::Context;
use entity::{group_nestings, groups};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};
use serde_json::json;
use uuid::Uuid;

use super::{ctx::Ctx, spec::GroupSpec};
use crate::{
    audit::{EventType, Target},
    directory::nesting,
};

/// Whether the file declares any member group (apply then takes the
/// nesting lock).
pub fn declared(specs: &[GroupSpec]) -> bool {
    specs.iter().any(|g| g.member_groups().next().is_some())
}

/// Runs after every declared group exists. Removals first, so a file that
/// turns a nesting around never trips the cycle check on its own old edge.
pub async fn apply(
    conn: &impl ConnectionTrait,
    cx: &mut Ctx,
    specs: &[GroupSpec],
) -> anyhow::Result<()> {
    let mut plans = Vec::new();
    for spec in specs {
        let what = || format!("group `{}`", spec.display_name);
        let parent = cx
            .group(conn, &spec.display_name)
            .await
            .with_context(what)?;
        let mut wanted = Vec::new();
        for name in spec.member_groups() {
            wanted.push(cx.group(conn, name).await.with_context(what)?);
        }
        let existing = group_nestings::Entity::find()
            .filter(group_nestings::Column::TenantId.eq(cx.tenant_id))
            .filter(group_nestings::Column::GroupId.eq(parent.id))
            .all(conn)
            .await
            .context("loading member groups")?;
        plans.push((parent, wanted, existing));
    }
    for (parent, wanted, existing) in &plans {
        for edge in existing
            .iter()
            .filter(|e| e.managed && !wanted.iter().any(|g| g.id == e.member_group_id))
        {
            release(conn, cx, parent, edge.member_group_id).await?;
        }
    }
    for (parent, wanted, existing) in &plans {
        for member in wanted {
            let line = format!(
                "member group {} of {}",
                member.display_name, parent.display_name
            );
            let read = existing.iter().find(|e| e.member_group_id == member.id);
            if read.is_some_and(|e| !e.managed) && adopt(conn, parent.id, member.id).await? {
                cx.note(format!("~ {line}: adopted"));
                continue;
            }
            // New, or (`false`) already managed. Not trusting the read: an
            // edge deleted since is inserted (and checked) again.
            let added = nesting::insert_edge(conn, cx.tenant_id, parent.id, member.id, true)
                .await
                .with_context(|| format!("group `{}`", parent.display_name))?;
            if added {
                let details = json!({ "group_id": member.id, "display_name": member.display_name });
                let target = Some(Target::Group(parent.id));
                let event = EventType::GroupMemberGroupAdd;
                cx.record(conn, format!("+ {line}"), event, target, details)
                    .await?;
            }
        }
    }
    Ok(())
}

/// Takes over an edge apply doesn't manage yet; false when it is gone.
async fn adopt(conn: &impl ConnectionTrait, parent: Uuid, member: Uuid) -> anyhow::Result<bool> {
    let adopted = group_nestings::Entity::update_many()
        .col_expr(group_nestings::Column::Managed, true.into())
        .filter(group_nestings::Column::GroupId.eq(parent))
        .filter(group_nestings::Column::MemberGroupId.eq(member))
        .exec(conn)
        .await
        .context("adopting member group")?;
    Ok(adopted.rows_affected > 0)
}

/// Deletes a managed edge the file no longer lists (nothing to report when
/// the management API removed it meanwhile).
async fn release(
    conn: &impl ConnectionTrait,
    cx: &mut Ctx,
    parent: &groups::Model,
    member: Uuid,
) -> anyhow::Result<()> {
    let deleted = group_nestings::Entity::delete_many()
        .filter(group_nestings::Column::GroupId.eq(parent.id))
        .filter(group_nestings::Column::MemberGroupId.eq(member))
        .exec(conn)
        .await
        .context("removing member group")?;
    if deleted.rows_affected == 0 {
        return Ok(());
    }
    let name = groups::Entity::find_by_id(member)
        .one(conn)
        .await?
        .map_or_else(|| member.to_string(), |g| g.display_name);
    let line = format!("- member group {name} of {}", parent.display_name);
    let details = json!({ "group_id": member });
    let target = Some(Target::Group(parent.id));
    cx.record(
        conn,
        line,
        EventType::GroupMemberGroupRemove,
        target,
        details,
    )
    .await
}
