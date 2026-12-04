//! A federation group mapping into a parent group: the signed-in user
//! reaches the groups above it transitively, and the mapping only ever
//! writes the user's membership, never a group-in-group edge.

use crate::common::{
    federation::Fed,
    groups::{group, mapped, memberships, sign_in_with},
    nesting::nested,
};
use entity::group_nestings;
use oauth_server::directory::nesting;
use sea_orm::{EntityTrait, PaginatorTrait};
use serde_json::json;

#[tokio::test]
async fn a_mapped_parent_group_grants_its_parents_transitively() {
    let fed = Fed::new().await;
    let idp = fed.idp(json!({})).await;
    let (platform, k8s, vault) = (
        group(&fed, "Platform").await,
        group(&fed, "K8s admins").await,
        group(&fed, "Vault admins").await,
    );
    nested(&fed.f, &fed.admin, k8s, platform).await;
    nested(&fed.f, &fed.admin, vault, k8s).await;
    mapped(&fed, &idp, "groups", "platform", platform).await;

    let user = sign_in_with(&fed, &idp, json!({ "groups": ["platform"] })).await;
    assert_eq!(memberships(&fed, user.id).await, [(platform, false, true)]);
    let mut all = vec![platform, k8s, vault];
    all.sort();
    let tenant = fed.f.tenant.id;
    assert_eq!(
        nesting::user_groups(&fed.f.db, tenant, user.id)
            .await
            .unwrap(),
        all
    );
    let edges = group_nestings::Entity::find()
        .count(&fed.f.db)
        .await
        .unwrap();
    assert_eq!(edges, 2, "the mapping added no edge");

    // The claim value gone: the mapped membership goes, and with it the
    // groups above; the nesting itself stays.
    let user = sign_in_with(&fed, &idp, json!({ "groups": [] })).await;
    assert!(memberships(&fed, user.id).await.is_empty());
    assert!(
        nesting::user_groups(&fed.f.db, tenant, user.id)
            .await
            .unwrap()
            .is_empty()
    );
    let edges = group_nestings::Entity::find()
        .count(&fed.f.db)
        .await
        .unwrap();
    assert_eq!(edges, 2);
}
