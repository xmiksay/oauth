//! `oauth bootstrap --output json` (#125): one JSON object on stdout with the
//! outcome and, only when issued, the one-time password / client secret.

use std::process::{Command, Output};

use crate::common;

use crate::common::flow::Fixture;
use axum::http::StatusCode;
use entity::{
    enums::{AccessTokenFormat, ClientType, SigningAlg},
    users,
};
use oauth_server::{
    bootstrap::{self, Options, TenantOptions, provisioning},
    directory,
};
use sea_orm::{ActiveModelTrait, ActiveValue::Set, IntoActiveModel};
use serde_json::{Value, json};

const EMAIL: &str = "boot@example.com";

fn opts(client_id: &str, rotate: bool, adopt: bool) -> Options {
    Options {
        admin_email: Some(EMAIL.into()),
        tenant: Some(TenantOptions {
            slug: "contoso".into(),
            display_name: None,
            placement: None,
            host: None,
        }),
        provisioning: Some(provisioning::Options {
            client_id: client_id.into(),
            role: provisioning::Role::ReadWrite,
            rotate_secret: rotate,
            adopt,
        }),
        ..Default::default()
    }
}

async fn run_json(f: &Fixture, opts: &Options) -> Value {
    let report = bootstrap::run(&f.db, &f.config, opts).await.unwrap();
    let text = report.render_json().unwrap();
    assert!(!text.contains('\n'), "one line");
    serde_json::from_str(&text).unwrap()
}

async fn token_status(f: &Fixture, client_id: &str, secret: &str) -> StatusCode {
    let form = [
        ("grant_type", "client_credentials"),
        ("scope", "api://management-api/.default"),
    ];
    f.post_form("/oauth2/token", &form, Some((client_id, secret)))
        .await
        .0
}

#[tokio::test]
async fn json_report_carries_secrets_only_when_issued() {
    let f = Fixture::new().await;
    let first = run_json(&f, &opts("ci", false, false)).await;
    assert_eq!(
        first["tenant"],
        json!({ "slug": "contoso", "outcome": "existing" })
    );
    assert_eq!(first["admin"]["email"], EMAIL);
    assert_eq!(first["admin"]["outcome"], "created");
    assert_eq!(first["admin"]["disabled"], false);
    assert!(first["admin"]["one_time_password"].is_string());
    let p = &first["provisioning"];
    assert_eq!(p["client_id"], "ci");
    assert_eq!(p["outcome"], "created");
    assert_eq!(p["role"], "Directory.ReadWrite.All");
    assert_eq!(p["role_assigned"], true);
    assert!(p.get("takeover").is_none() && p.get("role_removed").is_none());
    let secret = p["client_secret"].as_str().unwrap().to_owned();
    assert_eq!(token_status(&f, "ci", &secret).await, StatusCode::OK);
    assert_eq!(first["warnings"], json!([]));

    let again = run_json(&f, &opts("ci", false, false)).await;
    assert_eq!(again["admin"]["outcome"], "existing");
    assert!(again["admin"].get("one_time_password").is_none());
    assert_eq!(again["provisioning"]["outcome"], "existing");
    assert_eq!(again["provisioning"]["role_assigned"], false);
    assert!(again["provisioning"].get("client_secret").is_none());
    assert_eq!(again["warnings"], json!([]));

    let rotated = run_json(&f, &opts("ci", true, false)).await;
    assert_eq!(rotated["provisioning"]["outcome"], "existing");
    let new = rotated["provisioning"]["client_secret"].as_str().unwrap();
    assert_ne!(new, secret);
    assert_eq!(token_status(&f, "ci", new).await, StatusCode::OK);
}

#[tokio::test]
async fn json_report_lists_the_warnings() {
    let f = Fixture::new().await;
    run_json(&f, &opts("ci", false, false)).await;
    let tenant = directory::find_tenant_by_slug(&f.db, "contoso")
        .await
        .unwrap()
        .unwrap();
    let admin = directory::find_user_by_email(&f.db, tenant.id, EMAIL)
        .await
        .unwrap()
        .unwrap();
    let mut row: users::ActiveModel = admin.into_active_model();
    row.disabled = Set(true);
    row.update(&f.db).await.unwrap();
    // An app nobody gave a provisioning role: taking it over is a warning.
    common::seed::add_app(
        &f.db,
        tenant.id,
        "report-sync",
        ClientType::Confidential,
        None,
        AccessTokenFormat::Jwt,
        SigningAlg::Rs256,
    )
    .await;

    let v = run_json(&f, &opts("report-sync", false, true)).await;
    assert_eq!(v["admin"]["disabled"], true);
    assert_eq!(v["provisioning"]["outcome"], "adopted");
    assert_eq!(v["provisioning"]["takeover"], "no_role");
    assert!(v["provisioning"].get("client_secret").is_none());
    assert_eq!(
        v["warnings"],
        json!([
            format!("{EMAIL} is disabled and cannot sign in."),
            "adopted existing app `report-sync` as the provisioning app.",
            "Assigned management API role Directory.ReadWrite.All to `report-sync`.",
        ])
    );
}

fn oauth(db_url: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_oauth"))
        .env_clear()
        .env("DATABASE_URL", db_url)
        .env("PUBLIC_URL", common::PUBLIC_URL)
        .env(
            "OAUTH_MASTER_KEY",
            "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=",
        )
        .env("RUST_LOG", "info")
        .args(args)
        .output()
        .unwrap()
}

#[tokio::test]
async fn the_binary_prints_one_object_on_stdout_and_logs_on_stderr() {
    // Unmigrated: the migrations' logs must not reach stdout either.
    let pg = common::start_db().await;
    let args = ["bootstrap", "--admin-email", EMAIL, "--output", "json"];
    let out = oauth(&pg.url, &args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let values: Vec<Value> = serde_json::Deserializer::from_slice(&out.stdout)
        .into_iter::<Value>()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(values.len(), 1);
    let v = &values[0];
    assert_eq!(
        v["tenant"],
        json!({ "slug": "system", "outcome": "created" })
    );
    let password = v["admin"]["one_time_password"].as_str().unwrap();
    assert!(!stderr.is_empty(), "the logs went somewhere");
    assert!(!stderr.contains(password));

    // A failed run prints nothing on stdout.
    let args = [
        "bootstrap",
        "--provisioning-app",
        "management-api",
        "--output",
        "json",
    ];
    let out = oauth(&pg.url, &args);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("built-in application"));
}
