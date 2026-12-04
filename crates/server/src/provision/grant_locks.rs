//! The consent grants apply may write, locked up front in one statement.
//!
//! A multi-resource refresh locks the user's grant and the admin grant of a
//! (client, resource) pair `FOR SHARE` in id order
//! (`consent::granted_scopes_for_share`). Apply writes consent rows in
//! several statements (one scope removal per scope, then admin consents),
//! so locking them as it goes would take them out of id order: holding a
//! user's grant while it waits for an older admin grant the refresh holds,
//! which waits for the user's grant. [`lock`] takes all of them first, in
//! id order; later writes only re-take locks apply already holds, and
//! [`ensure_locked`] refuses a grant created after [`lock`] ran.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, bail};
use entity::{app_scopes, applications, consent_grants as cg};
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    sea_query::Condition,
};
use uuid::Uuid;

use crate::db::lock::{LockRows, RowLock};

use super::{
    ctx::Ctx,
    spec::{AppSpec, ConsentSpec},
};

/// Locks `FOR UPDATE`, in id order, the grants of the tenant apply may
/// write, and records their ids in `cx.locked_grants`:
/// - every grant of a declared app the file removes a managed scope of
///   (all of them, not only those holding the value: a sign-in could add it
///   to another one while apply runs);
/// - every grant of an app apply deletes (`deleted`, cascades);
/// - every admin grant that is managed (pruned) or of a pair `consents`
///   declares (adopted, widened or narrowed).
///
/// Token requests for these grants wait for apply to commit, dry runs
/// included; other grants stay free.
pub async fn lock(
    conn: &impl ConnectionTrait,
    cx: &mut Ctx,
    apps: &[AppSpec],
    consents: &[ConsentSpec],
    deleted: &[applications::Model],
) -> anyhow::Result<()> {
    let losing = losing_scopes(conn, cx, apps).await?;
    let deleted: Vec<Uuid> = deleted.iter().map(|a| a.id).collect();
    // Declared pairs by app id. The apps are locked (`app_locks`), so their
    // client_ids can't change before the grants are.
    let names: Vec<&str> = consents
        .iter()
        .flat_map(|c| [c.client.as_str(), c.resource.as_str()])
        .collect();
    let ids: HashMap<String, Uuid> = applications::Entity::find()
        .select_only()
        .column(applications::Column::ClientId)
        .column(applications::Column::Id)
        .filter(applications::Column::TenantId.eq(cx.tenant_id))
        .filter(applications::Column::ClientId.is_in(names))
        .into_tuple::<(String, Uuid)>()
        .all(conn)
        .await
        .context("resolving declared consents")?
        .into_iter()
        .collect();
    let admin = consents
        .iter()
        .filter_map(|c| Some((*ids.get(&c.client)?, *ids.get(&c.resource)?)))
        .fold(
            Condition::any().add(cg::Column::Managed.eq(true)),
            |any, (client, resource)| {
                any.add(
                    Condition::all()
                        .add(cg::Column::ClientApplicationId.eq(client))
                        .add(cg::Column::ResourceApplicationId.eq(resource)),
                )
            },
        );
    let writable = Condition::any()
        .add(cg::Column::ResourceApplicationId.is_in(losing))
        .add(cg::Column::ResourceApplicationId.is_in(deleted.iter().copied()))
        .add(cg::Column::ClientApplicationId.is_in(deleted))
        .add(
            Condition::all()
                .add(cg::Column::UserId.is_null())
                .add(admin),
        );
    let locked: Vec<Uuid> = cg::Entity::find()
        .select_only()
        .column(cg::Column::Id)
        .filter(cg::Column::TenantId.eq(cx.tenant_id))
        .filter(writable)
        .order_by_asc(cg::Column::Id)
        .lock_rows(conn.get_database_backend(), RowLock::Update)
        .into_tuple()
        .all(conn)
        .await
        .context("locking consent grants")?;
    cx.locked_grants.extend(locked);
    Ok(())
}

/// The locked, declared apps the file removes a managed scope of. Their
/// scopes can't change under apply: it holds the apps (`app_locks::lock`).
async fn losing_scopes(
    conn: &impl ConnectionTrait,
    cx: &Ctx,
    apps: &[AppSpec],
) -> anyhow::Result<Vec<Uuid>> {
    let locked: Vec<Uuid> = cx.locked_apps.iter().copied().collect();
    let client_ids: HashMap<Uuid, String> = applications::Entity::find()
        .select_only()
        .column(applications::Column::Id)
        .column(applications::Column::ClientId)
        .filter(applications::Column::TenantId.eq(cx.tenant_id))
        .filter(applications::Column::Id.is_in(locked.iter().copied()))
        .into_tuple::<(Uuid, String)>()
        .all(conn)
        .await
        .context("reading managed scopes")?
        .into_iter()
        .collect();
    let managed: Vec<(Uuid, String)> = app_scopes::Entity::find()
        .select_only()
        .column(app_scopes::Column::ApplicationId)
        .column(app_scopes::Column::Value)
        .filter(app_scopes::Column::TenantId.eq(cx.tenant_id))
        .filter(app_scopes::Column::Managed.eq(true))
        .filter(app_scopes::Column::ApplicationId.is_in(locked))
        .into_tuple()
        .all(conn)
        .await
        .context("reading managed scopes")?;
    let scopes: Vec<(Uuid, String, String)> = managed
        .into_iter()
        .filter_map(|(id, value)| Some((id, client_ids.get(&id)?.clone(), value)))
        .collect();
    Ok(removed_from(&scopes, apps))
}

/// Of `(app id, client_id, value)` managed scopes, the apps whose declared
/// scopes no longer list one of theirs. Undeclared apps are deleted, not
/// trimmed.
fn removed_from(scopes: &[(Uuid, String, String)], apps: &[AppSpec]) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = scopes
        .iter()
        .filter(|(_, client_id, value)| {
            apps.iter()
                .find(|s| &s.client_id == client_id)
                .is_some_and(|s| !s.scopes.iter().any(|w| &w.value == value))
        })
        .map(|(id, _, _)| *id)
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// Refuses grants apply wrote but [`lock`] didn't lock (the management API
/// or a sign-in created them while apply ran): they weren't taken in id
/// order with the others. Apply stops instead of committing.
pub fn ensure_locked(locked: &HashSet<Uuid>, ids: &[Uuid]) -> anyhow::Result<()> {
    if ids.iter().any(|id| !locked.contains(id)) {
        bail!("a consent grant was created while apply ran; run apply again");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::parse;

    #[test]
    fn only_locked_grants_may_be_written() {
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let locked = HashSet::from([a]);
        assert!(ensure_locked(&locked, &[]).is_ok());
        assert!(ensure_locked(&locked, &[a]).is_ok());
        assert!(ensure_locked(&locked, &[a, b]).is_err());
    }

    #[test]
    fn only_declared_apps_dropping_a_managed_scope_lose_scopes() {
        let spec = parse(
            "tenant: t
applications:
  - { client_id: kept, display_name: K, scopes: [{ value: a }, { value: b }] }
  - { client_id: trimmed, display_name: T, scopes: [{ value: a }] }
",
        )
        .unwrap();
        let (kept, trimmed, gone) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let row = |id: Uuid, client: &str, value: &str| (id, client.to_owned(), value.to_owned());
        let scopes = [
            row(kept, "kept", "a"),
            row(kept, "kept", "b"),
            row(trimmed, "trimmed", "a"),
            row(trimmed, "trimmed", "b"),
            row(trimmed, "trimmed", "c"),
            row(gone, "gone", "a"),
        ];
        assert_eq!(removed_from(&scopes, &spec.applications), vec![trimmed]);
        assert!(removed_from(&[], &spec.applications).is_empty());
    }
}
