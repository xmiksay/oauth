//! Consent evaluation (Entra model): a delegated scope of a resource is
//! covered when a user grant or a tenant-wide admin grant (`user_id NULL`)
//! for (client, resource) lists it. Scopes marked `admin_consent_required`
//! can only be covered by an admin; users are never offered them.
//!
//! OIDC scopes (`openid profile email offline_access groups roles`) need no consent here:
//! `consent_grants` is keyed by a resource app and these belong to none.

use std::collections::HashSet;

use crate::db::lock::{LockRows, RowLock};
use anyhow::Context;
use entity::{StringList, app_scopes, consent_grants};
use sea_orm::{
    ActiveModelTrait,
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder,
    sea_query::{Condition, OnConflict},
};
use uuid::Uuid;

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Granted,
    /// The user may approve these scope values.
    NeedsUser(Vec<String>),
    /// These scope values need an administrator's grant first.
    NeedsAdmin(Vec<String>),
}

/// `force` = `prompt=consent`: ask again for every user-consentable scope.
pub fn evaluate(
    requested: &[app_scopes::Model],
    granted: &HashSet<String>,
    force: bool,
) -> Decision {
    let missing: Vec<&app_scopes::Model> = requested
        .iter()
        .filter(|s| !granted.contains(&s.value))
        .collect();
    let admin_only: Vec<String> = missing
        .iter()
        .filter(|s| s.admin_consent_required)
        .map(|s| s.value.clone())
        .collect();
    if !admin_only.is_empty() {
        return Decision::NeedsAdmin(admin_only);
    }
    let ask: Vec<String> = if force {
        requested
            .iter()
            .filter(|s| !s.admin_consent_required)
            .map(|s| s.value.clone())
            .collect()
    } else {
        missing.iter().map(|s| s.value.clone()).collect()
    };
    if ask.is_empty() {
        Decision::Granted
    } else {
        Decision::NeedsUser(ask)
    }
}

/// Union of the user's own grant and the tenant-wide admin grant.
pub async fn granted_scopes(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    client_app_id: Uuid,
    resource_app_id: Uuid,
    user_id: Uuid,
) -> anyhow::Result<HashSet<String>> {
    load_granted(
        conn,
        tenant_id,
        client_app_id,
        resource_app_id,
        user_id,
        false,
    )
    .await
}

/// [`granted_scopes`] with the grant rows locked `FOR SHARE` (inside a
/// transaction): a concurrent withdrawal then waits for that transaction to
/// commit, so its token revocation sees whatever the transaction issued.
pub async fn granted_scopes_for_share(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    client_app_id: Uuid,
    resource_app_id: Uuid,
    user_id: Uuid,
) -> anyhow::Result<HashSet<String>> {
    load_granted(
        conn,
        tenant_id,
        client_app_id,
        resource_app_id,
        user_id,
        true,
    )
    .await
}

async fn load_granted(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    client_app_id: Uuid,
    resource_app_id: Uuid,
    user_id: Uuid,
    lock: bool,
) -> anyhow::Result<HashSet<String>> {
    let mut select = consent_grants::Entity::find()
        .filter(consent_grants::Column::TenantId.eq(tenant_id))
        .filter(consent_grants::Column::ClientApplicationId.eq(client_app_id))
        .filter(consent_grants::Column::ResourceApplicationId.eq(resource_app_id))
        .filter(
            Condition::any()
                .add(consent_grants::Column::UserId.is_null())
                .add(consent_grants::Column::UserId.eq(user_id)),
        );
    if lock {
        // In id order, as a scope deletion locks the grants it rewrites
        // (`api::apps_scopes::delete_scope`).
        select = select
            .order_by_asc(consent_grants::Column::Id)
            .lock_rows(conn.get_database_backend(), RowLock::Share);
    }
    let grants = select.all(conn).await.context("loading consent grants")?;
    Ok(grants.into_iter().flat_map(|g| g.scopes).collect())
}

/// `consent_grants.admin_grant` for a grant of `user_id`: `Some(true)` on
/// the admin grant (no user), `None` on a user's; its UNIQUE key allows one
/// admin grant per (client, resource).
pub fn admin_grant(user_id: Option<Uuid>) -> Option<bool> {
    user_id.is_none().then_some(true)
}

/// Records a grant — a user's, or with `user_id = None` the tenant-wide
/// admin grant — merging with what was granted before. Returns its id.
///
/// An existing grant is locked `FOR UPDATE` and merged; otherwise the row is
/// inserted `ON CONFLICT DO NOTHING`, and a concurrent insert that won is
/// then found (and merged) on the second pass.
pub async fn store_grant(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    client_app_id: Uuid,
    resource_app_id: Uuid,
    user_id: Option<Uuid>,
    scopes: &[String],
) -> anyhow::Result<Uuid> {
    for _ in 0..2 {
        let found = consent_grants::Entity::find()
            .filter(consent_grants::Column::TenantId.eq(tenant_id))
            .filter(consent_grants::Column::ClientApplicationId.eq(client_app_id))
            .filter(consent_grants::Column::ResourceApplicationId.eq(resource_app_id))
            .filter(match user_id {
                Some(user_id) => consent_grants::Column::UserId.eq(user_id),
                None => consent_grants::Column::UserId.is_null(),
            })
            .lock_rows(conn.get_database_backend(), RowLock::Update)
            .one(conn)
            .await
            .context("loading consent grant")?;
        if let Some(found) = found {
            let id = found.id;
            let merged = merge(&found.scopes, scopes);
            let mut row: consent_grants::ActiveModel = found.into();
            row.scopes = Set(merged);
            row.updated_at = Set(chrono::Utc::now().fixed_offset());
            row.update(conn).await.context("merging consent grant")?;
            return Ok(id);
        }
        let id = Uuid::now_v7();
        let row = consent_grants::ActiveModel {
            id: Set(id),
            tenant_id: Set(tenant_id),
            client_application_id: Set(client_app_id),
            resource_application_id: Set(resource_app_id),
            user_id: Set(user_id),
            scopes: Set(scopes.into()),
            admin_grant: Set(admin_grant(user_id)),
            ..Default::default()
        };
        let principal = match user_id {
            Some(_) => consent_grants::Column::UserId,
            None => consent_grants::Column::AdminGrant,
        };
        let inserted = consent_grants::Entity::insert(row)
            .on_conflict(
                OnConflict::columns([
                    consent_grants::Column::ClientApplicationId,
                    consent_grants::Column::ResourceApplicationId,
                    principal,
                ])
                .do_nothing()
                .to_owned(),
            )
            .exec_without_returning(conn)
            .await
            .context("storing consent grant")?;
        if inserted > 0 {
            return Ok(id);
        }
    }
    anyhow::bail!("consent grant kept changing while being stored")
}

/// The stored scopes after granting `more`: the sorted union.
fn merge(stored: &[String], more: &[String]) -> StringList {
    let set: std::collections::BTreeSet<&String> = stored.iter().chain(more).collect();
    set.into_iter().cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(value: &str, admin: bool) -> app_scopes::Model {
        app_scopes::Model {
            id: Uuid::now_v7(),
            tenant_id: Uuid::nil(),
            application_id: Uuid::nil(),
            value: value.into(),
            description: String::new(),
            admin_consent_required: admin,
            managed: false,
            created_at: chrono::Utc::now().fixed_offset(),
        }
    }

    fn granted(values: &[&str]) -> HashSet<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn covered_scopes_are_granted() {
        let req = [scope("read", false), scope("admin", true)];
        assert_eq!(
            evaluate(&req, &granted(&["read", "admin"]), false),
            Decision::Granted
        );
        assert_eq!(evaluate(&[], &granted(&[]), true), Decision::Granted);
    }

    #[test]
    fn missing_user_scopes_are_asked() {
        let req = [scope("read", false), scope("write", false)];
        assert_eq!(
            evaluate(&req, &granted(&["read"]), false),
            Decision::NeedsUser(vec!["write".into()])
        );
    }

    #[test]
    fn missing_admin_scope_blocks_even_if_user_scopes_missing() {
        let req = [scope("read", false), scope("admin", true)];
        assert_eq!(
            evaluate(&req, &granted(&[]), false),
            Decision::NeedsAdmin(vec!["admin".into()])
        );
    }

    #[test]
    fn prompt_consent_asks_again_for_user_scopes_only() {
        let req = [scope("read", false), scope("admin", true)];
        assert_eq!(
            evaluate(&req, &granted(&["read", "admin"]), true),
            Decision::NeedsUser(vec!["read".into()])
        );
        // Nothing user-consentable: nothing to ask.
        assert_eq!(
            evaluate(&[scope("admin", true)], &granted(&["admin"]), true),
            Decision::Granted
        );
    }

    #[test]
    fn merge_is_the_sorted_union() {
        let list = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            merge(&list(&["write", "read"]), &list(&["admin", "read"])),
            ["admin", "read", "write"]
        );
        assert_eq!(merge(&[], &list(&["b", "a"])), ["a", "b"]);
    }

    #[test]
    fn only_the_admin_grant_takes_the_admin_slot() {
        assert_eq!(admin_grant(None), Some(true));
        assert_eq!(admin_grant(Some(Uuid::now_v7())), None);
    }
}
