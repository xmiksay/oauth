//! `pkce_required` (#126): confidential clients may opt out of PKCE; a PKCE
//! that is sent is still verified, a code issued without a challenge refuses
//! any verifier, public clients can't opt out. Management API and apply.

use crate::common::{
    browser::{authorize_url, query_of},
    flow::{Fixture, VERIFIER, WEB_CB},
    mgmt::{
        app_admin_token, app_by_client_id, audited, call, mint_user_token, post, user_with_roles,
    },
};
use axum::http::{Method, StatusCode};
use entity::{applications, enums::DirectoryRole::GlobalAdmin};
use oauth_server::provision::{self, Options, Report};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::{Value, json};

const NO_PKCE: [(&str, &str); 2] = [("code_challenge", ""), ("code_challenge_method", "")];

async fn set_required(
    f: &Fixture,
    app: &applications::Model,
    required: bool,
) -> (StatusCode, Value) {
    let token = app_admin_token(f).await;
    let path = format!("/api/v1/applications/{}", app.id);
    let body = json!({ "pkce_required": required });
    call(&f.app, Method::PATCH, &path, Some(&token), Some(&body)).await
}

/// Signs ann in for `web-app`; the code, or the error redirect's `error`.
async fn web_code(f: &Fixture, extra: &[(&str, &str)]) -> Result<String, String> {
    let url = authorize_url("web-app", WEB_CB, "openid", extra);
    let mut browser = f.browser();
    match browser.authorize(&url).await {
        Ok(_) => Ok(browser.login_for_code(&url, "ann@example.com").await),
        Err(redirect) => Err(query_of(&redirect)["error"].clone()),
    }
}

/// Redeems as `web-app` with `verifier` (or none) and the secret (or none).
async fn redeem(
    f: &Fixture,
    code: &str,
    verifier: Option<&str>,
    secret: bool,
) -> (StatusCode, Value) {
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", WEB_CB),
    ];
    if let Some(verifier) = verifier {
        form.push(("code_verifier", verifier));
    }
    if !secret {
        form.push(("client_id", "web-app"));
    }
    let basic = secret.then_some(("web-app", f.web_secret.as_str()));
    let (status, _, body) = f.post_form("/oauth2/token", &form, basic).await;
    (status, body)
}

#[tokio::test]
async fn pkce_is_required_by_default() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let path = format!("/api/v1/applications/{}", f.web.id);
    let (_, app) = call(&f.app, Method::GET, &path, Some(&token), None).await;
    assert_eq!(app["pkce_required"], true);
    assert_eq!(web_code(&f, &NO_PKCE).await.unwrap_err(), "invalid_request");
    let wrong = [("code_challenge_method", "plain")];
    assert_eq!(web_code(&f, &wrong).await.unwrap_err(), "invalid_request");
}

#[tokio::test]
async fn confidential_client_without_pkce_uses_its_secret() {
    let f = Fixture::new().await;
    let (status, app) = set_required(&f, &f.web, false).await;
    assert_eq!(status, StatusCode::OK, "{app}");
    assert_eq!(app["pkce_required"], false);
    let events = audited(&f.db, "application.update", f.web.id).await;
    assert_eq!(events[0]["fields"], json!(["pkce_required"]));

    let code = web_code(&f, &NO_PKCE).await.unwrap();
    // Downgrade protection: no challenge at authorize, no verifier here —
    // and the refusal doesn't burn the code.
    let (status, body) = redeem(&f, &code, Some(VERIFIER), true).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_grant"))
    );
    // Still a confidential client: no secret, no tokens.
    let (status, body) = redeem(&f, &code, None, false).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, tokens) = redeem(&f, &code, None, true).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert!(tokens["id_token"].is_string());

    // A request that names only a method is malformed, not "without PKCE".
    let method_only = [("code_challenge", ""), ("code_challenge_method", "S256")];
    assert_eq!(
        web_code(&f, &method_only).await.unwrap_err(),
        "invalid_request"
    );
}

#[tokio::test]
async fn sent_pkce_is_still_verified() {
    let f = Fixture::new().await;
    set_required(&f, &f.web, false).await;
    for bad in [
        [("code_challenge", "abc")],
        [("code_challenge_method", "plain")],
    ] {
        assert_eq!(
            web_code(&f, &bad).await.unwrap_err(),
            "invalid_request",
            "{bad:?}"
        );
    }
    let code = web_code(&f, &[]).await.unwrap();
    let wrong = format!("{}x", &VERIFIER[..VERIFIER.len() - 1]);
    let (status, body) = redeem(&f, &code, Some(&wrong), true).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_grant"))
    );
    let (status, body) = redeem(&f, &code, None, true).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_request"))
    );
    let (status, body) = redeem(&f, &code, Some(VERIFIER), true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn turning_pkce_back_on_strands_codes_issued_without_it() {
    let f = Fixture::new().await;
    set_required(&f, &f.web, false).await;
    let code = web_code(&f, &NO_PKCE).await.unwrap();
    assert_eq!(set_required(&f, &f.web, true).await.0, StatusCode::OK);
    let (status, body) = redeem(&f, &code, None, true).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_grant"))
    );
}

#[tokio::test]
async fn only_confidential_clients_may_opt_out() {
    let f = Fixture::new().await;
    let token = app_admin_token(&f).await;
    let (status, body) = set_required(&f, &f.spa, false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let public = json!({ "display_name": "P", "client_type": "public", "pkce_required": false });
    assert_eq!(
        post(&f, &token, "/api/v1/applications", public).await.0,
        StatusCode::BAD_REQUEST
    );
    let conf = json!({ "display_name": "C", "pkce_required": false });
    let (status, app) = post(&f, &token, "/api/v1/applications", conf).await;
    assert_eq!(
        (status, &app["pkce_required"]),
        (StatusCode::CREATED, &json!(false))
    );
    // An app that opted out can't become public (client_type is fixed).
    let path = format!("/api/v1/applications/{}", app["id"].as_str().unwrap());
    let body = json!({ "client_type": "public", "pkce_required": true });
    let (status, _) = call(&f.app, Method::PATCH, &path, Some(&token), Some(&body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The DB backs the rule up.
    let refused = entity::applications::Entity::update_many()
        .col_expr(
            entity::applications::Column::PkceRequired,
            sea_orm::sea_query::Expr::value(false),
        )
        .filter(sea_orm::ColumnTrait::eq(
            &entity::applications::Column::Id,
            f.spa.id,
        ))
        .exec(&f.db)
        .await;
    assert!(refused.is_err());
}

#[tokio::test]
async fn builtin_apps_never_opt_out() {
    let f = Fixture::new().await;
    let ga = user_with_roles(&f.db, f.tenant.id, "ga@example.com", &[GlobalAdmin]).await;
    let ga = mint_user_token(&f.db, &f.config, &f.tenant, &ga).await;
    let api = app_by_client_id(&f.db, f.tenant.id, "management-api").await;
    let path = format!("/api/v1/applications/{}", api.id);
    let body = json!({ "pkce_required": false });
    let (status, _) = call(&f.app, Method::PATCH, &path, Some(&ga), Some(&body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

async fn apply(f: &Fixture, yaml: &str, dry_run: bool) -> anyhow::Result<Report> {
    let spec = provision::parse(yaml)?;
    provision::run(&f.db, &f.config, &spec, &Options { dry_run }, &|_: &str| {
        None
    })
    .await
}

async fn stored(f: &Fixture, client_id: &str) -> bool {
    applications::Entity::find()
        .filter(applications::Column::ClientId.eq(client_id))
        .one(&f.db)
        .await
        .unwrap()
        .unwrap()
        .pkce_required
}

const LEGACY: &str = r"
tenant: contoso
applications:
  - client_id: legacy
    display_name: Legacy
    redirect_uris: [https://legacy.example/cb]
    pkce_required: false
";

#[tokio::test]
async fn apply_sets_and_changes_it() {
    let f = Fixture::new().await;
    apply(&f, LEGACY, false).await.unwrap();
    assert!(!stored(&f, "legacy").await);
    let back_on = LEGACY.replace("pkce_required: false", "pkce_required: true");
    let report = apply(&f, &back_on, true).await.unwrap();
    assert_eq!(
        report.changes,
        ["~ application legacy: pkce_required: FALSE -> TRUE"]
    );
    assert!(!stored(&f, "legacy").await, "dry run writes nothing");
    apply(&f, &back_on, false).await.unwrap();
    assert!(stored(&f, "legacy").await);
    let app = app_by_client_id(&f.db, f.tenant.id, "legacy").await;
    let events = audited(&f.db, "application.update", app.id).await;
    assert_eq!(events[0]["fields"], json!(["pkce_required"]));

    let public = LEGACY.replace(
        "display_name: Legacy",
        "display_name: L\n    client_type: public",
    );
    let public = public.replace("client_id: legacy", "client_id: legacy-spa");
    let err = apply(&f, &public, false).await.unwrap_err();
    assert!(format!("{err:#}").contains("pkce_required"), "{err:#}");
}
