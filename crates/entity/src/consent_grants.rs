//! `consent_grants` table.

use sea_orm::entity::prelude::*;

use crate::StringList;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "consent_grants")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub client_application_id: Uuid,
    pub resource_application_id: Uuid,
    /// `None` = admin consent on behalf of every user in the tenant.
    pub user_id: Option<Uuid>,
    /// Granted scope values of the resource app.
    pub scopes: StringList,
    /// Created or adopted by `oauth apply`, which may delete it.
    pub managed: bool,
    /// `Some(true)` exactly on the admin grant (`user_id` `None`): its UNIQUE
    /// key allows one per (client, resource) (DB CHECK ties it to `user_id`).
    pub admin_grant: Option<bool>,
    pub created_at: DateTimeWithTimeZone,
    pub updated_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
