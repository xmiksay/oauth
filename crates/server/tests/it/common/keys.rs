//! The stored normalized keys (`users.email_key`, `groups.display_name_key`)
//! the schema can't derive itself: tests of each write path check them here.

use entity::{groups, users};
use sea_orm::{DatabaseConnection, EntityTrait};

/// Every user's and group's key is the fold of its current value.
pub async fn assert_normalized(db: &DatabaseConnection) {
    for user in users::Entity::find().all(db).await.unwrap() {
        assert_eq!(user.email_key, entity::fold::key(&user.email), "{user:?}");
    }
    for group in groups::Entity::find().all(db).await.unwrap() {
        assert_eq!(
            group.display_name_key,
            entity::fold::key(&group.display_name),
            "{group:?}"
        );
    }
}
