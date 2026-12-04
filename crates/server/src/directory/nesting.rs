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
//! advisory lock, before its IdP and user locks). Nothing ever waits for it
//! while holding a row lock, so it can't close a deadlock with the global
//! order IdP → user → application → consent / session → tokens.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use anyhow::Context;
use sea_orm::{ConnectionTrait, DbBackend, Statement};
use uuid::Uuid;

use super::DirectoryError;

/// The longest allowed chain of group-in-group edges.
pub const MAX_DEPTH: i32 = 8;

/// Recursion bound of every query walking the graph: a safety net only
/// (the writers keep chains at most [`MAX_DEPTH`] long and acyclic).
const WALK_LIMIT: i32 = 2 * MAX_DEPTH;

pub const CYCLE: &str =
    "a group can't be a member of itself, directly or through its member groups";

/// Serializes the tenant's nesting writes until the transaction ends.
pub async fn lock(conn: &impl ConnectionTrait, tenant_id: Uuid) -> anyhow::Result<()> {
    conn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT pg_advisory_xact_lock(hashtextextended('group-nesting:' || $1::text, 0))",
        [tenant_id.into()],
    ))
    .await
    .context("acquiring the group nesting lock")?;
    Ok(())
}

/// Every group the user is in, directly or through nested groups, by id.
pub async fn user_groups(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    user_id: Uuid,
) -> anyhow::Result<Vec<Uuid>> {
    let rows = conn
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            r"WITH RECURSIVE g(id, depth) AS (
                  SELECT group_id, 0 FROM group_members WHERE tenant_id = $1 AND user_id = $2
                  UNION
                  SELECT e.group_id, g.depth + 1 FROM group_nestings e JOIN g ON e.member_group_id = g.id
                  WHERE e.tenant_id = $1 AND g.depth < $3
              )
              SELECT DISTINCT id FROM g ORDER BY id",
            [tenant_id.into(), user_id.into(), WALK_LIMIT.into()],
        ))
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
    let row = conn
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            r"WITH RECURSIVE up(id, depth) AS (
                  SELECT $2::uuid, 0
                  UNION
                  SELECT e.group_id, up.depth + 1 FROM group_nestings e JOIN up ON e.member_group_id = up.id
                  WHERE e.tenant_id = $1 AND up.depth < $4
              ), down(id, depth) AS (
                  SELECT $3::uuid, 0
                  UNION
                  SELECT e.member_group_id, down.depth + 1 FROM group_nestings e JOIN down ON e.group_id = down.id
                  WHERE e.tenant_id = $1 AND down.depth < $4
              )
              SELECT EXISTS (SELECT 1 FROM up WHERE id = $3) AS cycle,
                     (SELECT max(depth) FROM up) AS above,
                     (SELECT max(depth) FROM down) AS below",
            [
                tenant_id.into(),
                parent.into(),
                member.into(),
                WALK_LIMIT.into(),
            ],
        ))
        .await
        .context("checking group nesting")?
        .context("group nesting check returned no row")?;
    let read = |col: &str| row.try_get::<i32>("", col);
    let cycle: bool = row.try_get("", "cycle").context("reading nesting check")?;
    let (above, below) = (read("above"), read("below"));
    let (above, below) = (
        above.context("reading nesting check")?,
        below.context("reading nesting check")?,
    );
    if let Some(why) = refusal(cycle, above, below) {
        return Err(DirectoryError::Invalid(why));
    }
    let added = conn
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            r"INSERT INTO group_nestings (tenant_id, group_id, member_group_id, managed)
              VALUES ($1, $2, $3, $4) ON CONFLICT (group_id, member_group_id) DO NOTHING",
            [
                tenant_id.into(),
                parent.into(),
                member.into(),
                managed.into(),
            ],
        ))
        .await
        .context("adding group nesting")?;
    Ok(added.rows_affected() > 0)
}

/// The `(parent, member)` edges below `root`: the groups whose members are
/// (transitively) members of `root`.
pub async fn edges_below(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    root: Uuid,
) -> anyhow::Result<Vec<(Uuid, Uuid)>> {
    let rows = conn
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            r"WITH RECURSIVE d(id, depth) AS (
                  SELECT $2::uuid, 0
                  UNION
                  SELECT e.member_group_id, d.depth + 1 FROM group_nestings e JOIN d ON e.group_id = d.id
                  WHERE e.tenant_id = $1 AND d.depth < $3
              )
              SELECT DISTINCT e.group_id, e.member_group_id
              FROM group_nestings e JOIN d ON e.group_id = d.id WHERE e.tenant_id = $1",
            [tenant_id.into(), root.into(), WALK_LIMIT.into()],
        ))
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
