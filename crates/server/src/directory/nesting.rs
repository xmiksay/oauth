//! Nested groups (`group_nestings`): a group can be a member of another
//! group, and a user is a member of every group above the ones they are
//! directly in. [`user_groups`] is THE transitive resolution every consumer
//! (claims, userinfo, role assignments, "assignment required") goes through.
//!
//! Integrity: the graph stays acyclic and no chain of group edges is longer
//! than [`MAX_DEPTH`]. Writers adding an edge hold [`lock`] (per tenant,
//! transaction-scoped) and then [`insert_edge`] checks against what is
//! committed, so two concurrent writes can't each pass the check and close a
//! cycle together. Removing an edge (or a group) can't break either rule
//! and takes no lock.
//!
//! Lock order: [`lock`] is taken before any row lock of the transaction
//! (the management API takes it first; `oauth apply` right after its own
//! `apply:` lock, before its IdP and user locks). Both are rows of the
//! `locks` table (`db::locks`). Nothing ever waits for it
//! while holding a row lock, so it can't close a deadlock with the global
//! order IdP → user → application → consent / session → tokens.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use anyhow::Context;
use entity::group_nestings;
use sea_orm::{
    ActiveValue::Set,
    ConnectionTrait, EntityTrait, QueryResult, TryInsertResult,
    sea_query::{
        CommonTableExpression, Expr, ExprTrait, JoinType, Query, SelectStatement, UnionType,
        WithClause,
    },
};
use uuid::Uuid;

use super::DirectoryError;
use crate::db::locks;

/// The longest allowed chain of group-in-group edges.
pub const MAX_DEPTH: i32 = 8;

/// Recursion bound of every query walking the graph: a safety net only
/// (the writers keep chains at most [`MAX_DEPTH`] long and acyclic).
const WALK_LIMIT: i32 = 2 * MAX_DEPTH;

pub const CYCLE: &str =
    "a group can't be a member of itself, directly or through its member groups";

/// Serializes the tenant's nesting writes until the transaction ends.
pub async fn lock(conn: &impl ConnectionTrait, tenant_id: Uuid) -> anyhow::Result<()> {
    locks::take(conn, &locks::per_tenant("group-nesting", tenant_id))
        .await
        .context("acquiring the group nesting lock")
}

/// Which way a walk follows the edges.
#[derive(Clone, Copy)]
enum Direction {
    /// From a member group to the groups it is in.
    Up,
    /// From a group to its member groups.
    Down,
}

/// `WITH RECURSIVE w(id, depth) AS (anchor UNION step)`: every group
/// reachable from the anchor's `(id, depth)` rows within [`WALK_LIMIT`]
/// edges, with its distance.
fn walk(tenant_id: Uuid, anchor: SelectStatement, direction: Direction) -> WithClause {
    let (from, next) = match direction {
        Direction::Up => ("member_group_id", "group_id"),
        Direction::Down => ("group_id", "member_group_id"),
    };
    let step = Query::select()
        .expr(Expr::col(("e", next)))
        .expr(Expr::col(("w", "depth")).add(1))
        .from_as("group_nestings", "e")
        .join(
            JoinType::InnerJoin,
            "w",
            Expr::col(("e", from)).equals(("w", "id")),
        )
        .and_where(Expr::col(("e", "tenant_id")).eq(tenant_id))
        .and_where(Expr::col(("w", "depth")).lt(WALK_LIMIT))
        .to_owned();
    let mut walked = anchor;
    walked.union(UnionType::Distinct, step);
    let cte = CommonTableExpression::new()
        .query(walked)
        .columns(["id", "depth"])
        .table_name("w")
        .to_owned();
    WithClause::new().recursive(true).cte(cte).to_owned()
}

/// The anchor of a walk starting at `group` alone.
fn from_group(group: Uuid) -> SelectStatement {
    Query::select()
        .expr(Expr::val(group))
        .expr(Expr::val(0))
        .to_owned()
}

/// Every group the user is in, directly or through nested groups, by id.
pub async fn user_groups(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    user_id: Uuid,
) -> anyhow::Result<Vec<Uuid>> {
    let direct = Query::select()
        .column("group_id")
        .expr(Expr::val(0))
        .from("group_members")
        .and_where(Expr::col("tenant_id").eq(tenant_id))
        .and_where(Expr::col("user_id").eq(user_id))
        .to_owned();
    let query = walk(tenant_id, direct, Direction::Up).query(
        Query::select()
            .distinct()
            .column("id")
            .from("w")
            .order_by("id", sea_orm::Order::Asc)
            .to_owned(),
    );
    let rows = conn
        .query_all(&query)
        .await
        .context("loading group memberships")?;
    rows.iter()
        .map(|r| r.try_get::<Uuid>("", "id"))
        .collect::<Result<_, _>>()
        .context("reading group memberships")
}

/// Why `member` can't become a member of `parent`, if it can't: `cycle`
/// when `parent` is `member` or below it; otherwise the resulting longest
/// chain is `above` (edges above `parent`) + 1 + `below` (edges below
/// `member`).
pub fn refusal(cycle: bool, above: i32, below: i32) -> Option<String> {
    if cycle {
        return Some(CYCLE.into());
    }
    let depth = above + 1 + below;
    (depth > MAX_DEPTH).then(|| {
        format!(
            "groups would nest {depth} levels deep; at most {MAX_DEPTH} levels of groups in groups are allowed"
        )
    })
}

/// The groups a walk from `group` reaches, with the longest distance seen
/// (`group` itself at 0).
async fn reach(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    group: Uuid,
    direction: Direction,
) -> anyhow::Result<BTreeMap<Uuid, i32>> {
    let query = walk(tenant_id, from_group(group), direction).query(
        Query::select()
            .column("id")
            .column("depth")
            .from("w")
            .to_owned(),
    );
    let rows = conn
        .query_all(&query)
        .await
        .context("checking group nesting")?;
    let mut out = BTreeMap::new();
    for row in &rows {
        let id: Uuid = row.try_get("", "id").context("reading nesting check")?;
        let depth = depth(row).context("reading nesting check")?;
        let max = out.entry(id).or_insert(depth);
        *max = Ord::max(*max, depth);
    }
    Ok(out)
}

/// The walk's `depth`: `0`, `+ 1` per step — typed `integer` by Postgres,
/// possibly `bigint` elsewhere.
fn depth(row: &QueryResult) -> anyhow::Result<i32> {
    match row.try_get::<i32>("", "depth") {
        Ok(depth) => Ok(depth),
        Err(_) => Ok(i32::try_from(row.try_get::<i64>("", "depth")?)?),
    }
}

/// Makes `member` a member of `parent` (both of the tenant) after the
/// cycle and depth checks; false when it already was one. The caller holds
/// [`lock`].
pub async fn insert_edge(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    parent: Uuid,
    member: Uuid,
    managed: bool,
) -> Result<bool, DirectoryError> {
    let up = reach(conn, tenant_id, parent, Direction::Up).await?;
    let down = reach(conn, tenant_id, member, Direction::Down).await?;
    let cycle = up.contains_key(&member);
    let above = up.values().copied().max().unwrap_or(0);
    let below = down.values().copied().max().unwrap_or(0);
    if let Some(why) = refusal(cycle, above, below) {
        return Err(DirectoryError::Invalid(why));
    }
    let added = group_nestings::Entity::insert(group_nestings::ActiveModel {
        tenant_id: Set(tenant_id),
        group_id: Set(parent),
        member_group_id: Set(member),
        managed: Set(managed),
        ..Default::default()
    })
    .on_conflict_do_nothing_on([
        group_nestings::Column::GroupId,
        group_nestings::Column::MemberGroupId,
    ])
    .exec_without_returning(conn)
    .await
    .context("adding group nesting")?;
    Ok(matches!(added, TryInsertResult::Inserted(n) if n > 0))
}

/// The `(parent, member)` edges below `root`: the groups whose members are
/// (transitively) members of `root`.
pub async fn edges_below(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    root: Uuid,
) -> anyhow::Result<Vec<(Uuid, Uuid)>> {
    let query = walk(tenant_id, from_group(root), Direction::Down).query(
        Query::select()
            .distinct()
            .column(("e", "group_id"))
            .column(("e", "member_group_id"))
            .from_as("group_nestings", "e")
            .join(
                JoinType::InnerJoin,
                "w",
                Expr::col(("e", "group_id")).equals(("w", "id")),
            )
            .and_where(Expr::col(("e", "tenant_id")).eq(tenant_id))
            .to_owned(),
    );
    let rows = conn
        .query_all(&query)
        .await
        .context("loading nested groups")?;
    rows.iter()
        .map(|r| {
            Ok((
                r.try_get("", "group_id")?,
                r.try_get("", "member_group_id")?,
            ))
        })
        .collect::<Result<_, sea_orm::DbErr>>()
        .context("reading nested groups")
}

/// For `root` and every group below it (`edges` from [`edges_below`]), the
/// shortest chain of groups from `root` down to it (`root` first; ties go
/// to the smallest ids, so the result is stable).
pub fn shortest_paths(root: Uuid, edges: &[(Uuid, Uuid)]) -> BTreeMap<Uuid, Vec<Uuid>> {
    let mut children: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    for (parent, member) in edges {
        children.entry(*parent).or_default().insert(*member);
    }
    let mut paths = BTreeMap::from([(root, vec![root])]);
    let mut queue = VecDeque::from([root]);
    while let Some(id) = queue.pop_front() {
        let Some(path) = paths.get(&id).cloned() else {
            continue;
        };
        for child in children.get(&id).into_iter().flatten() {
            if paths.contains_key(child) {
                continue;
            }
            let mut next = path.clone();
            next.push(*child);
            paths.insert(*child, next);
            queue.push_back(*child);
        }
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    #[test]
    fn cycles_and_depth_are_refused() {
        assert_eq!(refusal(true, 0, 0).as_deref(), Some(CYCLE));
        assert_eq!(refusal(false, 0, 0), None);
        assert_eq!(refusal(false, 3, 4), None);
        let refused = refusal(false, 4, 4).unwrap();
        assert!(refused.contains("9 levels"), "{refused}");
    }

    #[test]
    fn paths_are_the_shortest_from_the_root() {
        // 1 → 2 → 3 → 5, 1 → 4 → 5, 4 → 6; 7 → 8 is not below 1.
        let edges = [
            (id(1), id(2)),
            (id(2), id(3)),
            (id(3), id(5)),
            (id(1), id(4)),
            (id(4), id(5)),
            (id(4), id(6)),
            (id(7), id(8)),
        ];
        let paths = shortest_paths(id(1), &edges);
        assert_eq!(paths[&id(1)], [id(1)]);
        assert_eq!(paths[&id(3)], [id(1), id(2), id(3)]);
        assert_eq!(paths[&id(5)], [id(1), id(4), id(5)]);
        assert_eq!(paths[&id(6)], [id(1), id(4), id(6)]);
        assert!(!paths.contains_key(&id(8)));
    }

    #[test]
    fn ties_go_to_the_smallest_ids() {
        let edges = [
            (id(1), id(3)),
            (id(1), id(2)),
            (id(3), id(4)),
            (id(2), id(4)),
        ];
        assert_eq!(shortest_paths(id(1), &edges)[&id(4)], [id(1), id(2), id(4)]);
    }
}
