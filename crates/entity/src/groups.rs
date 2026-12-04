//! `groups` table.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "groups")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub display_name: String,
    pub description: Option<String>,
    /// Created or adopted by `oauth apply`, which may delete it.
    pub managed: bool,
    /// `fold::key(display_name)`, kept by `before_save`; UNIQUE per tenant.
    pub display_name_key: String,
    pub created_at: DateTimeWithTimeZone,
    pub updated_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {
    /// Keeps `display_name_key` in step with every `display_name` an
    /// `ActiveModel` writes (`insert` / `update` / `save`; never write
    /// `display_name` around them).
    async fn before_save<C>(mut self, _db: &C, _insert: bool) -> Result<Self, DbErr>
    where
        C: ConnectionTrait,
    {
        if let sea_orm::ActiveValue::Set(name) = &self.display_name {
            self.display_name_key = sea_orm::ActiveValue::Set(crate::fold::key(name));
        }
        Ok(self)
    }
}
