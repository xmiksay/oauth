//! Backend-neutral fixture writes (sea-query, bound values): what tests
//! used to do with hand-written Postgres SQL.

use chrono::Duration;
use entity::{group_members, group_nestings, groups};
use sea_orm::{
    ActiveModelTrait,
    ActiveValue::Set,
    ConnectionTrait, EntityTrait,
    sea_query::{Expr, ExprTrait, Query},
};
use uuid::Uuid;

/// `UPDATE {table} SET {column} = <now - ago>` (every row, or only `id`):
/// backdates a timestamp, e.g. to expire a row. A bound value, so it
/// compares right on every backend (SQLite stores timestamps as text).
pub async fn backdate(
    db: &impl ConnectionTrait,
    table: &'static str,
    column: &'static str,
    ago: Duration,
    id: Option<Uuid>,
) {
    let mut update = Query::update();
    update
        .table(table)
        .value(column, Expr::val(chrono::Utc::now().fixed_offset() - ago));
    if let Some(id) = id {
        update.and_where(Expr::col("id").eq(id));
    }
    db.execute(&update).await.unwrap();
}

/// [`backdate`] `expires_at` by a second: the row expired just now.
pub async fn expire(db: &impl ConnectionTrait, table: &'static str, id: Option<Uuid>) {
    backdate(db, table, "expires_at", Duration::seconds(1), id).await;
}

/// `DELETE FROM {table}`.
pub async fn clear(db: &impl ConnectionTrait, table: &'static str) {
    db.execute(&Query::delete().from_table(table).to_owned())
        .await
        .unwrap();
}

/// Groups `{prefix}1` … `{prefix}{n}` in `tenant_id` (through the entity, so
/// their name keys are filled); their ids in that order.
pub async fn add_groups(
    db: &impl ConnectionTrait,
    tenant_id: Uuid,
    prefix: &str,
    n: usize,
) -> Vec<Uuid> {
    let mut ids = Vec::with_capacity(n);
    for i in 1..=n {
        let row = groups::ActiveModel {
            id: Set(Uuid::now_v7()),
            tenant_id: Set(tenant_id),
            display_name: Set(format!("{prefix}{i}")),
            ..Default::default()
        }
        .insert(db)
        .await
        .unwrap();
        ids.push(row.id);
    }
    ids
}

/// Makes `user_id` a member of each of `groups`.
pub async fn add_memberships(
    db: &impl ConnectionTrait,
    tenant_id: Uuid,
    groups: &[Uuid],
    user_id: Uuid,
) {
    group_members::Entity::insert_many(groups.iter().map(|&group_id| group_members::ActiveModel {
        tenant_id: Set(tenant_id),
        group_id: Set(group_id),
        user_id: Set(user_id),
        ..Default::default()
    }))
    .exec_without_returning(db)
    .await
    .unwrap();
}

/// Makes `member` a member group of each of `parents`.
pub async fn add_parents(
    db: &impl ConnectionTrait,
    tenant_id: Uuid,
    parents: &[Uuid],
    member: Uuid,
) {
    group_nestings::Entity::insert_many(parents.iter().map(|&group_id| {
        group_nestings::ActiveModel {
            tenant_id: Set(tenant_id),
            group_id: Set(group_id),
            member_group_id: Set(member),
            ..Default::default()
        }
    }))
    .exec_without_returning(db)
    .await
    .unwrap();
}
