//! Nested groups through the management API: member groups, parent groups,
//! transitive members with their path, integrity (cycles, depth) and
//! deletion.

use crate::common::{
    flow::Fixture,
    mgmt::audited,
    nesting::{GROUPS, admin, api, group, ids, join, nest, nested, unnest},
    seed::add_user,
};
use axum::http::{Method, StatusCode};
use entity::group_nestings;
use oauth_server::directory::nesting::CYCLE;
use sea_orm::{EntityTrait, PaginatorTrait};
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
async fn member_groups_are_added_listed_and_removed_with_audit() {
    let f = Fixture::new().await;
    let token = admin(&f).await;
    let (platform, k8s) = (
        group(&f, &token, "Platform").await,
        group(&f, &token, "K8s admins").await,
    );
    nested(&f, &token, k8s, platform).await;
    let (st, out) = nest(&f, &token, k8s, platform).await;
    assert_eq!(st, StatusCode::CONFLICT, "{out}");
    let path = format!("{GROUPS}/{k8s}/member-groups");
    let (st, list) = api(&f, &token, Method::GET, &path, None).await;
    assert_eq!(st, StatusCode::OK, "{list}");
    assert_eq!(ids(&list), [platform]);
    assert_eq!(list["items"][0]["display_name"], "Platform");
    let path = format!("{GROUPS}/{platform}/member-of");
    let (_, parents) = api(&f, &token, Method::GET, &path, None).await;
    assert_eq!(ids(&parents), [k8s]);
    // Direct user members stay their own list.
    let path = format!("{GROUPS}/{k8s}/members");
    let (_, users) = api(&f, &token, Method::GET, &path, None).await;
    assert_eq!(users["items"], json!([]));
    assert_eq!(
        audited(&f.db, "group.member_group_add", k8s).await,
        [json!({ "group_id": platform, "display_name": "Platform" })]
    );

    assert_eq!(
        unnest(&f, &token, k8s, platform).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        unnest(&f, &token, k8s, platform).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        audited(&f.db, "group.member_group_remove", k8s).await,
        [json!({ "group_id": platform })]
    );
    let (_, parents) = api(
        &f,
        &token,
        Method::GET,
        &path.replace("members", "member-of"),
        None,
    )
    .await;
    assert!(ids(&parents).is_empty());
}

#[tokio::test]
async fn unknown_groups_and_readers_are_refused() {
    let f = Fixture::new().await;
    let token = admin(&f).await;
    let g = group(&f, &token, "G").await;
    let (st, out) = nest(&f, &token, g, Uuid::now_v7()).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{out}");
    assert_eq!(out["error_description"], "group not found", "{out}");
    let (st, _) = nest(&f, &token, Uuid::now_v7(), g).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    for path in ["member-groups", "member-of", "transitive-members"] {
        let path = format!("{GROUPS}/{}/{path}", Uuid::now_v7());
        assert_eq!(
            api(&f, &token, Method::GET, &path, None).await.0,
            StatusCode::NOT_FOUND
        );
    }
    // ApplicationAdmin reads the directory but can't write it.
    let reader = crate::common::mgmt::app_admin_token(&f).await;
    let other = group(&f, &token, "Other").await;
    let (st, _) = nest(&f, &reader, g, other).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let path = format!("{GROUPS}/{g}/member-groups");
    assert_eq!(
        api(&f, &reader, Method::GET, &path, None).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn cycles_are_refused() {
    let f = Fixture::new().await;
    let token = admin(&f).await;
    let (a, b, c) = (
        group(&f, &token, "A").await,
        group(&f, &token, "B").await,
        group(&f, &token, "C").await,
    );
    let (st, out) = nest(&f, &token, a, a).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{out}");
    assert_eq!(out["error_description"], CYCLE);
    nested(&f, &token, a, b).await;
    let (st, out) = nest(&f, &token, b, a).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{out}");
    assert_eq!(out["error_description"], CYCLE);
    nested(&f, &token, b, c).await;
    let (st, _) = nest(&f, &token, c, a).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // A diamond is no cycle.
    nested(&f, &token, a, c).await;
    let edges = group_nestings::Entity::find().count(&f.db).await.unwrap();
    assert_eq!(edges, 3);
}

#[tokio::test]
async fn chains_are_at_most_eight_edges_deep() {
    let f = Fixture::new().await;
    let token = admin(&f).await;
    let mut chain = Vec::new();
    for i in 0..10 {
        chain.push(group(&f, &token, &format!("L{i}")).await);
    }
    // L0 ⊃ L1 ⊃ … ⊃ L8: eight edges.
    for pair in chain[..9].windows(2) {
        nested(&f, &token, pair[0], pair[1]).await;
    }
    let (st, out) = nest(&f, &token, chain[8], chain[9]).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{out}");
    assert!(
        out["error_description"]
            .as_str()
            .unwrap()
            .contains("9 levels"),
        "{out}"
    );
    // Joining two chains in the middle counts both halves: 4 + 1 + 4.
    let (x, y) = (group(&f, &token, "X").await, group(&f, &token, "Y").await);
    nested(&f, &token, x, y).await;
    let (st, _) = nest(&f, &token, chain[8], x).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = nest(&f, &token, chain[6], x).await;
    assert_eq!(st, StatusCode::NO_CONTENT, "6 + 1 + 1 edges");
    let (st, _) = nest(&f, &token, y, chain[9]).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "6 + 1 + 1 + 1 edges");
}

#[tokio::test]
async fn transitive_members_carry_their_path() {
    let f = Fixture::new().await;
    let token = admin(&f).await;
    let (top, mid, leaf) = (
        group(&f, &token, "Top").await,
        group(&f, &token, "Mid").await,
        group(&f, &token, "Leaf").await,
    );
    nested(&f, &token, top, mid).await;
    nested(&f, &token, mid, leaf).await;
    let bob = add_user(&f.db, f.tenant.id, "bob@example.com", false).await;
    let cid = add_user(&f.db, f.tenant.id, "cid@example.com", false).await;
    join(&f, &token, top, f.user.id).await;
    join(&f, &token, leaf, bob.id).await;
    join(&f, &token, mid, cid.id).await;
    // Through Leaf as well, but the shortest path wins.
    join(&f, &token, leaf, cid.id).await;
    let path = format!("{GROUPS}/{top}/transitive-members?limit=2");
    let (st, page) = api(&f, &token, Method::GET, &path, None).await;
    assert_eq!(st, StatusCode::OK, "{page}");
    let path_of = |item: &serde_json::Value| -> Vec<String> {
        item["path"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["display_name"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(ids(&page), [f.user.id, bob.id]);
    assert_eq!(page["items"][0]["email"], "ann@example.com");
    assert_eq!(path_of(&page["items"][0]), ["Top"]);
    assert_eq!(path_of(&page["items"][1]), ["Top", "Mid", "Leaf"]);
    let cursor = page["next_cursor"].as_str().unwrap();
    let path = format!("{GROUPS}/{top}/transitive-members?limit=2&cursor={cursor}");
    let (_, page) = api(&f, &token, Method::GET, &path, None).await;
    assert_eq!(ids(&page), [cid.id]);
    assert_eq!(path_of(&page["items"][0]), ["Top", "Mid"]);
    assert!(page["next_cursor"].is_null());
    // Only what is below: Leaf has bob and cid.
    let path = format!("{GROUPS}/{leaf}/transitive-members");
    let (_, page) = api(&f, &token, Method::GET, &path, None).await;
    assert_eq!(ids(&page), [bob.id, cid.id]);
}

#[tokio::test]
async fn deleting_a_group_drops_its_nestings_both_ways() {
    let f = Fixture::new().await;
    let token = admin(&f).await;
    let (top, mid, leaf) = (
        group(&f, &token, "Top").await,
        group(&f, &token, "Mid").await,
        group(&f, &token, "Leaf").await,
    );
    nested(&f, &token, top, mid).await;
    nested(&f, &token, mid, leaf).await;
    let path = format!("{GROUPS}/{mid}");
    let (st, _) = api(&f, &token, Method::DELETE, &path, None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(
        group_nestings::Entity::find().count(&f.db).await.unwrap(),
        0
    );
    // Top and Leaf are now free to nest the other way.
    nested(&f, &token, leaf, top).await;
}
