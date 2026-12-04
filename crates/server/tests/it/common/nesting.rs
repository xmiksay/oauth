//! Nested group helpers: groups, memberships and nestings through the
//! management API as a UserAdmin of the fixture tenant.

use axum::http::{Method, StatusCode};
use entity::enums::DirectoryRole;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    flow::Fixture,
    mgmt::{call, mint_user_token, user_with_roles},
};

pub const GROUPS: &str = "/api/v1/groups";

/// A token of a fresh UserAdmin of the fixture tenant.
pub async fn admin(f: &Fixture) -> String {
    let ua = user_with_roles(
        &f.db,
        f.tenant.id,
        &format!("ua-{}@example.com", Uuid::now_v7()),
        &[DirectoryRole::UserAdmin],
    )
    .await;
    mint_user_token(&f.db, &f.config, &f.tenant, &ua).await
}

pub async fn api(
    f: &Fixture,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    call(&f.app, method, path, Some(token), body.as_ref()).await
}

pub async fn group(f: &Fixture, token: &str, name: &str) -> Uuid {
    let body = json!({ "display_name": name });
    let (st, out) = api(f, token, Method::POST, GROUPS, Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    Uuid::parse_str(out["id"].as_str().unwrap()).unwrap()
}

/// Makes `member` a member of `parent`.
pub async fn nest(f: &Fixture, token: &str, parent: Uuid, member: Uuid) -> (StatusCode, Value) {
    let path = format!("{GROUPS}/{parent}/member-groups");
    let body = json!({ "group_id": member });
    api(f, token, Method::POST, &path, Some(body)).await
}

pub async fn nested(f: &Fixture, token: &str, parent: Uuid, member: Uuid) {
    let (st, out) = nest(f, token, parent, member).await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{out}");
}

pub async fn unnest(f: &Fixture, token: &str, parent: Uuid, member: Uuid) -> StatusCode {
    let path = format!("{GROUPS}/{parent}/member-groups/{member}");
    api(f, token, Method::DELETE, &path, None).await.0
}

/// Adds `user` to `group` directly.
pub async fn join(f: &Fixture, token: &str, group: Uuid, user: Uuid) {
    let path = format!("{GROUPS}/{group}/members");
    let body = json!({ "user_id": user });
    let (st, out) = api(f, token, Method::POST, &path, Some(body)).await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{out}");
}

/// The ids of a list response's items.
pub fn ids(list: &Value) -> Vec<Uuid> {
    list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| Uuid::parse_str(i["id"].as_str().unwrap()).unwrap())
        .collect()
}
