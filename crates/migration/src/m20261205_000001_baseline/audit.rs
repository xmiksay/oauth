//! The audit log. `event_type` comes from the closed `audit::EventType`
//! enum and `target_type` from `audit::Target` (lowercase dotted names);
//! the application, not the schema, owns their format.

use sea_orm_migration::prelude::*;

use super::cols::*;

pub async fn up(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    create(
        manager,
        vec![audit_events()],
        vec![
            // Newest-first listing per tenant (cursor = id, UUIDv7 ~
            // insertion order), the retention sweep by age, and the
            // per-target / per-actor listings.
            newest_first("audit_events_tenant_id", &["tenant_id"]),
            index(
                "audit_events_tenant_at",
                "audit_events",
                &["tenant_id", "at"],
            ),
            newest_first("audit_events_target", &["tenant_id", "target_id"]),
            newest_first("audit_events_actor", &["tenant_id", "actor_id"]),
        ],
    )
    .await
}

/// An index on `cols` followed by `id DESC`.
fn newest_first(name: &'static str, cols: &[&'static str]) -> IndexCreateStatement {
    let mut index = index(name, "audit_events", cols);
    index.col(("id", IndexOrder::Desc));
    index
}

fn audit_events() -> TableCreateStatement {
    Table::create()
        .table("audit_events")
        .col(id())
        .col(uuid("tenant_id"))
        .col(timestamp_now("at"))
        .col(string("actor_type", 16))
        .col(uuid_null("actor_id"))
        .col(text("event_type"))
        .col(text_null("target_type"))
        .col(uuid_null("target_id"))
        .col(string("outcome", 8))
        .col(text_null("ip"))
        .col(json("details"))
        .foreign_key(&mut tenant_fk(
            "audit_events",
            "audit_events_tenant_id_fkey",
        ))
        .check(check(
            "audit_events_actor_type_check",
            one_of("actor_type", &["user", "application", "system", "apply"]),
        ))
        .check(check(
            "audit_events_outcome_check",
            one_of("outcome", &["success", "failure"]),
        ))
        .to_owned()
}
