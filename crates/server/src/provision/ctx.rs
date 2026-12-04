//! What every apply step shares: the tenant, the change log (the dry-run
//! diff) and the audit events, recorded as actor `apply`.

use std::{collections::HashSet, str::FromStr};

use anyhow::Context;
use entity::{applications, consent_grants, enums::Outcome, groups, users};
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, ModelTrait, QueryFilter,
    sea_query::{PostgresQueryBuilder, QueryBuilder},
};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    audit::{self, Actor, EventType, Target},
    directory,
};

pub struct Ctx {
    pub tenant_id: Uuid,
    pub changes: Vec<String>,
    /// Ids of the rows the file declares: pruning deletes the managed rows
    /// not in here (ids, not names, so case folding can't mismatch).
    pub kept: HashSet<Uuid>,
    /// The identity providers [`super::idps::lock_all`] locked before any
    /// user: only these may be locked again later.
    pub locked_idps: HashSet<Uuid>,
    /// The tenant's `allow_non_expiring_secrets`, read `FOR SHARE` before
    /// any other lock: managed client secrets then never expire.
    pub non_expiring_secrets: bool,
    /// The existing applications [`super::app_locks::lock`] locked to write before any
    /// app write: only these may be locked again later.
    pub locked_apps: HashSet<Uuid>,
    /// The consent grants [`super::grant_locks::lock`] locked before any
    /// consent write: only these may be written later.
    pub locked_grants: HashSet<Uuid>,
    /// Token revocations the consent writes call for, held back until the
    /// last of them ([`super::consents::revoke_tokens`]).
    pub revocations: Vec<Revocation>,
}

/// Tokens to revoke once apply has written every consent: a multi-resource
/// refresh holds a consent row `FOR SHARE` before it locks its token, so
/// apply must never hold a token row while it waits for a consent row
/// (global order consent → tokens).
pub enum Revocation {
    /// A deleted scope `value` of the app `resource` (`refresh::revoke_by_scope`).
    Scope { resource: Uuid, value: String },
    /// A deleted (narrowed or pruned) admin consent grant.
    Grant(consent_grants::Model),
}

impl Ctx {
    /// Logs a change that isn't audited (apply's own marker).
    pub fn note(&mut self, line: String) {
        self.changes.push(line);
    }

    /// Logs `line` (`+` create, `~` update, `-` delete) and audits it.
    pub async fn record(
        &mut self,
        conn: &impl ConnectionTrait,
        line: String,
        event_type: EventType,
        target: Option<Target>,
        details: Value,
    ) -> anyhow::Result<()> {
        self.changes.push(line);
        self.audit(conn, event_type, target, details).await
    }

    /// Audits a change without its own change-log line (several rows behind
    /// one line).
    pub async fn audit(
        &self,
        conn: &impl ConnectionTrait,
        event_type: EventType,
        target: Option<Target>,
        details: Value,
    ) -> anyhow::Result<()> {
        audit::record(
            conn,
            audit::Event {
                tenant_id: self.tenant_id,
                actor: Actor::Apply,
                event_type,
                target,
                outcome: Outcome::Success,
                ip: None,
                details,
            },
        )
        .await
    }

    pub async fn app(
        &self,
        conn: &impl ConnectionTrait,
        client_id: &str,
    ) -> anyhow::Result<applications::Model> {
        applications::Entity::find()
            .filter(applications::Column::TenantId.eq(self.tenant_id))
            .filter(applications::Column::ClientId.eq(client_id))
            .one(conn)
            .await
            .context("looking up application")?
            .with_context(|| format!("application `{client_id}` not found"))
    }

    pub async fn user(
        &self,
        conn: &impl ConnectionTrait,
        email: &str,
    ) -> anyhow::Result<users::Model> {
        directory::find_user_by_email(conn, self.tenant_id, email.trim())
            .await?
            .with_context(|| format!("user `{email}` not found"))
    }

    /// Group names are unique ignoring letter case.
    pub async fn find_group(
        &self,
        conn: &impl ConnectionTrait,
        name: &str,
    ) -> anyhow::Result<Option<groups::Model>> {
        groups::Entity::find()
            .filter(groups::Column::TenantId.eq(self.tenant_id))
            .filter(groups::Column::DisplayNameKey.eq(entity::fold::key(name.trim())))
            .one(conn)
            .await
            .context("looking up group")
    }

    pub async fn group(
        &self,
        conn: &impl ConnectionTrait,
        name: &str,
    ) -> anyhow::Result<groups::Model> {
        self.find_group(conn, name)
            .await?
            .with_context(|| format!("group `{name}` not found"))
    }
}

/// `field: old -> new` for each changed field that is a column of `M`.
/// A field that isn't one (the IdP's write-only `client_secret`, sealed in
/// another column) shows as `field: set`, so no secret ever reaches the
/// diff; callers only pass fields of the management API's bodies.
pub fn diff<M>(old: &M, new: &M, fields: &[&str]) -> Vec<String>
where
    M: ModelTrait,
    <M::Entity as EntityTrait>::Column: FromStr,
{
    fields
        .iter()
        .map(
            |field| match <M::Entity as EntityTrait>::Column::from_str(field) {
                Ok(col) => format!(
                    "{field}: {} -> {}",
                    render(&old.get(col)),
                    render(&new.get(col)),
                ),
                Err(_) => format!("{field}: set"),
            },
        )
        .collect()
}

/// A value as the diff shows it: SQL literal syntax, with a string list
/// (stored as a JSON array) as `ARRAY ['a','b']`.
fn render(value: &sea_orm::Value) -> String {
    if let sea_orm::Value::Json(Some(json)) = value
        && let Value::Array(items) = json.as_ref()
        && let Some(items) = items
            .iter()
            .map(|item| item.as_str())
            .collect::<Option<Vec<_>>>()
    {
        let items: Vec<String> = items
            .into_iter()
            .map(|s| PostgresQueryBuilder.value_to_string(&s.into()))
            .collect();
        return format!("ARRAY [{}]", items.join(","));
    }
    PostgresQueryBuilder.value_to_string(value)
}

/// `~ label: a, b` (+ `adopted` when apply took over an existing row; a
/// marker-only change is noted but not audited).
pub fn update_line(label: &str, changes: &[String], adopted: bool) -> String {
    let mut parts = changes.to_vec();
    if adopted {
        parts.push("adopted".to_owned());
    }
    format!("~ {label}: {}", parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn update_lines() {
        let two = strings(&["x: 1 -> 2", "y: set"]);
        assert_eq!(
            update_line("app a", &two, false),
            "~ app a: x: 1 -> 2, y: set"
        );
        assert_eq!(
            update_line("app a", &strings(&["x"]), true),
            "~ app a: x, adopted"
        );
        assert_eq!(update_line("app a", &[], true), "~ app a: adopted");
    }

    fn group(name: &str, description: Option<&str>) -> groups::Model {
        let now = chrono::Utc::now().fixed_offset();
        groups::Model {
            id: Uuid::nil(),
            tenant_id: Uuid::nil(),
            display_name: name.to_owned(),
            description: description.map(str::to_owned),
            managed: true,
            display_name_key: entity::fold::key(name),
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn diffs_show_old_and_new_values() {
        let old = group("Ops", None);
        let new = group("Operations", Some("on call"));
        assert_eq!(
            diff(&old, &new, &["display_name", "description"]),
            strings(&[
                "display_name: 'Ops' -> 'Operations'",
                "description: NULL -> 'on call'",
            ])
        );
    }

    #[test]
    fn diffs_never_show_values_of_non_columns() {
        let g = group("Ops", None);
        assert_eq!(
            diff(&g, &g, &["client_secret"]),
            strings(&["client_secret: set"])
        );
    }

    #[test]
    fn string_lists_render_as_arrays() {
        let list = |v: &[&str]| sea_orm::Value::from(entity::StringList(strings(v)));
        assert_eq!(
            render(&list(&["openid", "it's"])),
            r"ARRAY ['openid',E'it\'s']"
        );
        assert_eq!(render(&list(&[])), "ARRAY []");
        assert_eq!(render(&sea_orm::Value::from("x")), "'x'");
    }
}
