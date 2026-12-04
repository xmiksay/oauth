//! `oauth apply` with `applications[].allow_localhost_redirect` (#122):
//! the management API's rules, checked against the file's resulting state.

use crate::common::{
    flow::Fixture,
    mgmt::{app_by_client_id, audited},
};
use oauth_server::provision::{self, Options, Report};
use serde_json::json;

async fn apply(f: &Fixture, yaml: &str, dry_run: bool) -> anyhow::Result<Report> {
    let spec = provision::parse(yaml)?;
    provision::run(&f.db, &f.config, &spec, &Options { dry_run }, &|_: &str| {
        None
    })
    .await
}

async fn stored(f: &Fixture) -> (bool, Vec<String>) {
    let app = app_by_client_id(&f.db, f.tenant.id, "cli").await;
    (app.allow_localhost_redirect, app.redirect_uris.into_vec())
}

const CLI: &str = r"
tenant: contoso
applications:
  - client_id: cli
    display_name: CLI
    client_type: public
    redirect_uris: [http://localhost:8085/auth/callback]
    allow_localhost_redirect: true
";

#[tokio::test]
async fn apply_creates_and_changes_it() {
    let f = Fixture::new().await;
    apply(&f, CLI, false).await.unwrap();
    assert_eq!(
        stored(&f).await,
        (true, vec!["http://localhost:8085/auth/callback".to_owned()])
    );

    // Off, with the localhost URI swapped for 127.0.0.1 in the same file.
    let off = CLI
        .replace(
            "allow_localhost_redirect: true",
            "allow_localhost_redirect: false",
        )
        .replace("http://localhost:8085", "http://127.0.0.1");
    let report = apply(&f, &off, true).await.unwrap();
    assert_eq!(report.changes.len(), 1, "{:?}", report.changes);
    let line = &report.changes[0];
    assert!(line.starts_with("~ application cli: "), "{line}");
    assert!(
        line.contains("allow_localhost_redirect: TRUE -> FALSE"),
        "{line}"
    );
    assert!(stored(&f).await.0, "dry run writes nothing");
    apply(&f, &off, false).await.unwrap();
    assert_eq!(
        stored(&f).await,
        (false, vec!["http://127.0.0.1/auth/callback".to_owned()])
    );
    let app = app_by_client_id(&f.db, f.tenant.id, "cli").await;
    let events = audited(&f.db, "application.update", app.id).await;
    assert_eq!(
        events[0]["fields"],
        json!(["redirect_uris", "allow_localhost_redirect"])
    );
}

#[tokio::test]
async fn apply_refuses_what_the_api_refuses() {
    let f = Fixture::new().await;
    // Without the setting a localhost URI is refused.
    let without = CLI.replace("    allow_localhost_redirect: true\n", "");
    let err = apply(&f, &without, false).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("allow_localhost_redirect"),
        "{err:#}"
    );
    // Confidential clients can't opt in.
    let confidential = CLI.replace("client_type: public", "client_type: confidential");
    let err = apply(&f, &confidential, false).await.unwrap_err();
    assert!(format!("{err:#}").contains("public clients"), "{err:#}");
    // Turning it off while the URI stays.
    apply(&f, CLI, false).await.unwrap();
    let off = CLI.replace(
        "allow_localhost_redirect: true",
        "allow_localhost_redirect: false",
    );
    let err = apply(&f, &off, false).await.unwrap_err();
    assert!(format!("{err:#}").contains("localhost"), "{err:#}");
    assert!(stored(&f).await.0);
}
