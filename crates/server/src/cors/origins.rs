//! The origin index `application_origins`: one row per (app, origin) of
//! [`effective_origins`], so [`super::tenant_allows`] looks an origin up
//! instead of loading every app. Derived data, never written on its own:
//! every `ActiveModel` write of an app rewrites it on the same transaction
//! (`applications`' `after_save` → `entity::origins::sync`), an app's
//! deletion cascades, and startup ([`reconcile_all`]) fills apps written
//! before the index existed.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Context;
use entity::{application_origins, applications, origins};
use sea_orm::{ConnectionTrait, EntityTrait, QueryOrder};
use uuid::Uuid;

use super::effective_origins;
use crate::db::lock::{LockRows, RowLock};

/// Brings every app's rows in line (a no-op once they are): at startup,
/// inside the migration transaction. An app whose rows differ is re-read
/// under its writer lock (`FOR NO KEY UPDATE`, like `app_rules::lock_app`)
/// first, so a concurrent write on another replica can't be overwritten
/// with what this transaction read before it. Returns how many apps changed.
pub async fn reconcile_all(conn: &impl ConnectionTrait) -> anyhow::Result<usize> {
    let apps = applications::Entity::find()
        .order_by_asc(applications::Column::Id)
        .all(conn)
        .await
        .context("loading applications for the origin index")?;
    let stored = stored(conn).await?;
    let none = BTreeSet::new();
    let mut changed = 0;
    for app in apps {
        if wanted(&app) == *stored.get(&app.id).unwrap_or(&none) {
            continue;
        }
        let locked = applications::Entity::find_by_id(app.id)
            .lock_rows(conn.get_database_backend(), RowLock::NoKeyUpdate)
            .one(conn)
            .await
            .context("locking an application for the origin index")?;
        let Some(app) = locked else { continue };
        origins::sync(conn, &app)
            .await
            .context("rewriting the origin index")?;
        changed += 1;
    }
    Ok(changed)
}

fn wanted(app: &applications::Model) -> BTreeSet<String> {
    effective_origins(app).into_iter().collect()
}

/// The stored origins of every app.
async fn stored(conn: &impl ConnectionTrait) -> anyhow::Result<BTreeMap<Uuid, BTreeSet<String>>> {
    let rows = application_origins::Entity::find()
        .all(conn)
        .await
        .context("loading the origin index")?;
    let mut out: BTreeMap<Uuid, BTreeSet<String>> = BTreeMap::new();
    for row in rows {
        out.entry(row.application_id)
            .or_default()
            .insert(row.origin);
    }
    Ok(out)
}
