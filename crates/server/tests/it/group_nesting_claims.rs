//! Transitive membership in tokens: the `groups` claim (ID token, userinfo,
//! access token, overage), `id_token_groups: assigned`, role assignments to
//! parent groups (`roles`, `assignment_required`), and removal taking
//! effect on the next refresh.

use crate::common::{
    flow::Fixture,
    mgmt::{app_admin_token, call},
    nesting::{admin, group, nested, unnest},
    seed::{add_role, assign_role},
};
use axum::http::{Method, StatusCode};
use sea_orm::ConnectionTrait;
use serde_json::{Map, Value, json};
use uuid::Uuid;

const SCOPE: &str = "openid offline_access api://orders/Orders.Read";

async fn set_web(f: &Fixture, body: Value) {
    let token = app_admin_token(f).await;
    let path = format!("/api/v1/applications/{}", f.web.id);
    let (st, body) = call(&f.app, Method::PATCH, &path, Some(&token), Some(&body)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
}

async fn id_claims(f: &Fixture, tokens: &Value) -> Map<String, Value> {
    f.verify_jwt(tokens["id_token"].as_str().unwrap(), "web-app")
        .await
}

async fn at_claims(f: &Fixture, tokens: &Value) -> Map<String, Value> {
    f.verify_jwt(tokens["access_token"].as_str().unwrap(), "api://orders")
        .await
}

async fn userinfo(f: &Fixture, tokens: &Value) -> Value {
    let at = tokens["access_token"].as_str().unwrap();
    let (st, body) = call(&f.app, Method::GET, "/oauth2/userinfo", Some(at), None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    body
}

fn sorted(ids: &[Uuid]) -> Value {
    let mut ids = ids.to_vec();
    ids.sort();
    json!(ids.iter().map(Uuid::to_string).collect::<Vec<_>>())
}

#[tokio::test]
async fn groups_claims_carry_every_transitive_group_until_removed() {
    let f = Fixture::new().await;
    let token = admin(&f).await;
    // Approvers (ann's group) ⊂ Parent ⊂ Grandparent.
    let parent = group(&f, &token, "Parent").await;
    let grand = group(&f, &token, "Grandparent").await;
    group(&f, &token, "Unrelated").await;
    nested(&f, &token, parent, f.group).await;
    nested(&f, &token, grand, parent).await;
    set_web(&f, json!({ "id_token_groups": "all" })).await;
    let (_, tokens) = f.web_tokens(SCOPE, "ann@example.com").await;
    let all = sorted(&[f.group, parent, grand]);
    assert_eq!(id_claims(&f, &tokens).await["groups"], all);
    assert_eq!(at_claims(&f, &tokens).await["groups"], all);
    // Userinfo wants a token for itself (no resource scope).
    let (_, info_tokens) = f.web_tokens("openid", "ann@example.com").await;
    assert_eq!(userinfo(&f, &info_tokens).await["groups"], all);

    // Removing the nesting takes effect at the next refresh (and userinfo
    // reads memberships at call time).
    assert_eq!(
        unnest(&f, &token, grand, parent).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        userinfo(&f, &info_tokens).await["groups"],
        sorted(&[f.group, parent])
    );
    let (st, tokens) = f
        .refresh(tokens["refresh_token"].as_str().unwrap(), None)
        .await;
    assert_eq!(st, StatusCode::OK, "{tokens}");
    let left = sorted(&[f.group, parent]);
    assert_eq!(id_claims(&f, &tokens).await["groups"], left);
    assert_eq!(at_claims(&f, &tokens).await["groups"], left);
}

#[tokio::test]
async fn overage_counts_transitive_groups() {
    let f = Fixture::new().await;
    set_web(&f, json!({ "id_token_groups": "all" })).await;
    // 200 parents of Approvers: 201 groups, all but one through nesting.
    f.db.execute_unprepared(&format!(
        "WITH g AS (
             INSERT INTO groups (id, tenant_id, display_name, display_name_key)
             SELECT gen_random_uuid(), '{t}', 'p' || i, 'p' || i FROM generate_series(1, 200) i
             RETURNING id
         )
         INSERT INTO group_nestings (tenant_id, group_id, member_group_id)
         SELECT '{t}', id, '{g}' FROM g",
        t = f.tenant.id,
        g = f.group,
    ))
    .await
    .unwrap();
    let (_, tokens) = f.web_tokens(SCOPE, "ann@example.com").await;
    for claims in [id_claims(&f, &tokens).await, at_claims(&f, &tokens).await] {
        assert!(claims.get("groups").is_none());
        assert_eq!(claims["hasgroups"], true);
    }
}

#[tokio::test]
async fn a_role_of_a_parent_group_reaches_nested_members() {
    let f = Fixture::new().await;
    let token = admin(&f).await;
    let parent = group(&f, &token, "Web users").await;
    let grand = group(&f, &token, "Everyone").await;
    nested(&f, &token, parent, f.group).await;
    nested(&f, &token, grand, parent).await;
    let web_user = add_role(&f.db, &f.web, "Web.User", "user").await;
    assign_role(&f.db, &f.web, web_user, Some(parent), None).await;
    let boss = add_role(&f.db, &f.orders, "Orders.Boss", "user").await;
    assign_role(&f.db, &f.orders, boss, Some(grand), None).await;
    set_web(
        &f,
        json!({
            "assignment_required": true,
            "id_token_groups": "assigned",
            "id_token_roles": "assigned",
            "groups_claim_format": "name",
        }),
    )
    .await;
    // Ann holds Web.User only through Approvers ⊂ Web users.
    let (_, tokens) = f.web_tokens(SCOPE, "ann@example.com").await;
    let id = id_claims(&f, &tokens).await;
    assert_eq!(id["groups"], json!(["Web users"]));
    assert_eq!(id["roles"], json!(["Web.User"]));
    assert_eq!(
        at_claims(&f, &tokens).await["roles"],
        json!(["Orders.Approver", "Orders.Boss"])
    );
    let (_, info_tokens) = f.web_tokens("openid", "ann@example.com").await;
    assert_eq!(
        userinfo(&f, &info_tokens).await["roles"],
        json!(["Web.User"])
    );

    // Out of Web users: no longer assigned, the refresh is refused.
    assert_eq!(
        unnest(&f, &token, parent, f.group).await,
        StatusCode::NO_CONTENT
    );
    let (st, body) = f
        .refresh(tokens["refresh_token"].as_str().unwrap(), None)
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_grant");
}
