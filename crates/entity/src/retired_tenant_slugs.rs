//! `retired_tenant_slugs` table: slugs the system tenant gave up by a rename;
//! reserved against regular tenants for good.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "retired_tenant_slugs")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub slug: String,
    pub tenant_id: Uuid,
    pub retired_at: DateTimeWithTimeZone,
    /// Always `true`: with `tenant_id` it references the system tenant's
    /// `(id, system_slot)`, so the database refuses any other tenant's row.
    pub system_slot: bool,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
