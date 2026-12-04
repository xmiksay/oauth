//! `oauth apply` and application client secrets from `client_secret_env`
//! (#123): registered, rotated and removed on every run, never touching
//! secrets added through the management API.

use crate::common::{
    flow::Fixture,
    mgmt::{app_admin_token, app_by_client_id, audited, call, post},
};
use axum::http::{Method, StatusCode};
use entity::client_secrets;
use oauth_server::provision::{self, Options, Report};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
use serde_json::{Value, json};

const VAR: &str = "OAUTH_APPLY_DEPLOYER_SECRET";
// `openssl rand -base64 32`, base64url alphabet (no form-reserved `+` / `/`).
const A: &str = "fLWZTxQYoM4m6FgGm5CVQuZ-iAQXNZp2ypdbylO7aGI";
const B: &str = "h9zNy-tKW4Hu9Tg2mrIheCOPXGXxP3dMkjSBkMDRXLo";
const C: &str = "hglf59EbdzkoxZHUoob_zztxP-2OzGhWkqbbejVob1o";

const WITH_ENV: &str = r"
tenant: contoso
applications:
  - client_id: deployer
    display_name: Deployer
    client_secret_env: OAUTH_APPLY_DEPLOYER_SECRET
";

const WITHOUT_ENV: &str = r"
tenant: contoso
applications:
  - client_id: deployer
    display_name: Deployer
";

async fn apply_with(
    f: &Fixture,
    yaml: &str,
    value: Option<&str>,
    dry_run: bool,
) -> anyhow::Result<Report> {
    let spec = provision::parse(yaml)?;
    let env = |name: &str| (name == VAR).then(|| value.map(str::to_owned)).flatten();
    provision::run(&f.db, &f.config, &spec, &Options { dry_run }, &env).await
}

async fn apply(f: &Fixture, yaml: &str, value: Option<&str>) -> Report {
    apply_with(f, yaml, value, false).await.unwrap()
}

async fn token_status(f: &Fixture, secret: &str) -> StatusCode {
    let creds = [
        ("grant_type", "client_credentials"),
        ("scope", "api://ledger/.default"),
    ];
    f.post_form("/oauth2/token", &creds, Some(("deployer", secret)))
        .await
        .0
}

async fn secrets(f: &Fixture) -> Vec<client_secrets::Model> {
    let app = app_by_client_id(&f.db, f.tenant.id, "deployer").await;
    client_secrets::Entity::find()
        .filter(client_secrets::Column::ApplicationId.eq(app.id))
        .order_by_asc(client_secrets::Column::Id)
        .all(&f.db)
        .await
        .unwrap()
}

async fn events(f: &Fixture, event_type: &str) -> Vec<Value> {
    let app = app_by_client_id(&f.db, f.tenant.id, "deployer").await;
    audited(&f.db, event_type, app.id).await
}

fn secrets_path(app: &entity::applications::Model) -> String {
    format!("/api/v1/applications/{}/secrets", app.id)
}

#[tokio::test]
async fn a_secret_from_the_environment_is_set_kept_rotated_and_removed() {
    let f = Fixture::new().await;
    let report = apply(&f, WITH_ENV, Some(A)).await;
    assert!(
        report
            .changes
            .contains(&"~ application deployer: client_secret: set".to_owned()),
        "{report:?}"
    );
    assert_eq!(token_status(&f, A).await, StatusCode::OK);
    let rows = secrets(&f).await;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].managed);
    let added = events(&f, "application.secret_add").await;
    assert_eq!(added.len(), 1);
    assert_eq!(added[0]["secret_id"], rows[0].id.to_string());
    assert!(!added[0].to_string().contains(A));

    // A secret added through the API is never apply's.
    let token = app_admin_token(&f).await;
    let app = app_by_client_id(&f.db, f.tenant.id, "deployer").await;
    let (st, body) = post(&f, &token, &secrets_path(&app), json!({ "secret": C })).await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    assert_eq!(body["managed"], false);

    // Unchanged: no row, no audit event, no change line.
    let report = apply(&f, WITH_ENV, Some(A)).await;
    assert!(report.changes.is_empty(), "{report:?}");
    assert_eq!(secrets(&f).await.len(), 2);
    assert_eq!(events(&f, "application.secret_add").await.len(), 2);

    // A dry run of a rotation names it but never the values.
    let report = apply_with(&f, WITH_ENV, Some(B), true).await.unwrap();
    let rendered = report.render();
    assert!(
        rendered.contains("~ application deployer: client_secret: rotated"),
        "{rendered}"
    );
    for value in [A, B] {
        assert!(!rendered.contains(value));
    }
    assert_eq!(token_status(&f, A).await, StatusCode::OK);
    assert_eq!(token_status(&f, B).await, StatusCode::UNAUTHORIZED);

    // A changed value replaces apply's secret only.
    let report = apply(&f, WITH_ENV, Some(B)).await;
    assert_eq!(
        report.changes,
        ["~ application deployer: client_secret: rotated"]
    );
    assert_eq!(token_status(&f, A).await, StatusCode::UNAUTHORIZED);
    assert_eq!(token_status(&f, B).await, StatusCode::OK);
    assert_eq!(token_status(&f, C).await, StatusCode::OK);
    let removed = events(&f, "application.secret_remove").await;
    assert_eq!(removed, [json!({ "secret_id": rows[0].id })]);
    let (st, listed) = call(&f.app, Method::GET, &secrets_path(&app), Some(&token), None).await;
    assert_eq!(st, StatusCode::OK);
    let managed: Vec<_> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["managed"].clone())
        .collect();
    assert_eq!(managed, [json!(false), json!(true)], "{listed}");

    // Leaving `client_secret_env` out deletes apply's secret, not the API's.
    let report = apply(&f, WITHOUT_ENV, None).await;
    assert_eq!(
        report.changes,
        ["~ application deployer: client_secret: removed"]
    );
    assert_eq!(token_status(&f, B).await, StatusCode::UNAUTHORIZED);
    assert_eq!(token_status(&f, C).await, StatusCode::OK);
    let rows = secrets(&f).await;
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].managed);
}

#[tokio::test]
async fn an_api_secret_with_the_declared_value_is_adopted() {
    let f = Fixture::new().await;
    apply(&f, WITHOUT_ENV, None).await;
    let token = app_admin_token(&f).await;
    let app = app_by_client_id(&f.db, f.tenant.id, "deployer").await;
    let (st, body) = post(&f, &token, &secrets_path(&app), json!({ "secret": A })).await;
    assert_eq!(st, StatusCode::CREATED, "{body}");

    let report = apply(&f, WITH_ENV, Some(A)).await;
    assert_eq!(
        report.changes,
        ["~ application deployer: client_secret: adopted"]
    );
    let rows = secrets(&f).await;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].managed);
    assert_eq!(rows[0].id.to_string(), body["id"].as_str().unwrap());
    // Only the API's own registration was audited.
    assert_eq!(events(&f, "application.secret_add").await.len(), 1);
    assert_eq!(token_status(&f, A).await, StatusCode::OK);

    // Adopted, it is apply's to rotate.
    apply(&f, WITH_ENV, Some(B)).await;
    assert_eq!(token_status(&f, A).await, StatusCode::UNAUTHORIZED);
    assert_eq!(token_status(&f, B).await, StatusCode::OK);
}

#[tokio::test]
async fn bad_secrets_are_refused_without_quoting_them() {
    let f = Fixture::new().await;
    let err = format!(
        "{:#}",
        apply_with(&f, WITH_ENV, None, false).await.unwrap_err()
    );
    assert!(err.contains("application `deployer`"), "{err}");
    assert!(
        err.contains(&format!("`{VAR}` (client secret) is not set")),
        "{err}"
    );

    let weak = "password".repeat(8);
    let err = format!(
        "{:#}",
        apply_with(&f, WITH_ENV, Some(&weak), false)
            .await
            .unwrap_err()
    );
    assert!(err.contains(VAR), "{err}");
    assert!(!err.contains(&weak), "{err}");

    // Declared public in the file …
    let public = WITH_ENV.replace(
        "display_name: Deployer",
        "display_name: D\n    client_type: public",
    );
    let err = provision::parse(&public).unwrap_err().to_string();
    assert!(err.contains("public clients"), "{err}");
    // … or stored public.
    let stored = public.replace("    client_secret_env: OAUTH_APPLY_DEPLOYER_SECRET\n", "");
    apply(&f, &stored, None).await;
    let err = format!(
        "{:#}",
        apply_with(&f, WITH_ENV, Some(A), false).await.unwrap_err()
    );
    assert!(err.contains("public clients"), "{err}");
}

#[tokio::test]
async fn an_expired_declared_secret_fails_naming_the_app() {
    let f = Fixture::new().await;
    apply(&f, WITH_ENV, Some(A)).await;
    let id = secrets(&f).await[0].id;
    crate::common::rows::backdate(
        &f.db,
        "client_secrets",
        "expires_at",
        chrono::Duration::days(1),
        Some(id),
    )
    .await;
    let err = format!(
        "{:#}",
        apply_with(&f, WITH_ENV, Some(A), false).await.unwrap_err()
    );
    assert!(err.contains("application `deployer`"), "{err}");
    assert!(err.contains("expired"), "{err}");
    assert!(!err.contains(A), "{err}");
    // A new value replaces the expired one.
    let report = apply(&f, WITH_ENV, Some(B)).await;
    assert_eq!(
        report.changes,
        ["~ application deployer: client_secret: rotated"]
    );
}

#[tokio::test]
async fn managed_secrets_never_expire_when_the_tenant_allows_it() {
    let f = Fixture::new().await;
    apply(&f, WITH_ENV, Some(A)).await;
    let first = secrets(&f).await;
    assert!(first[0].expires_at.is_some(), "180 days by default");

    entity::tenants::Entity::update_many()
        .col_expr(
            entity::tenants::Column::AllowNonExpiringSecrets,
            sea_orm::sea_query::Expr::value(true),
        )
        .filter(sea_orm::ColumnTrait::eq(
            &entity::tenants::Column::Id,
            f.tenant.id,
        ))
        .exec(&f.db)
        .await
        .unwrap();
    // The lifetime is fixed at registration: an unchanged value keeps it.
    assert!(apply(&f, WITH_ENV, Some(A)).await.changes.is_empty());
    assert!(secrets(&f).await[0].expires_at.is_some());

    apply(&f, WITH_ENV, Some(B)).await;
    let rotated = secrets(&f).await;
    assert_eq!(rotated.len(), 1);
    assert!(rotated[0].expires_at.is_none());
    let added = events(&f, "application.secret_add").await;
    assert_eq!(added.last().unwrap()["never_expires"], true);
    assert_eq!(token_status(&f, B).await, StatusCode::OK);
}
