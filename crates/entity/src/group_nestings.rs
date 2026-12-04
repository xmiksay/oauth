//! `group_nestings` table: `member_group_id` is a member of `group_id`.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "group_nestings")]
pub struct Model {
    pub tenant_id: Uuid,
    /// The parent group.
    #[sea_orm(primary_key, auto_increment = false)]
    pub group_id: Uuid,
    /// The group that is a member of the parent.
    #[sea_orm(primary_key, auto_increment = false)]
    pub member_group_id: Uuid,
    /// Created or adopted by `oauth apply`, which may delete it.
    pub managed: bool,
    pub created_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
