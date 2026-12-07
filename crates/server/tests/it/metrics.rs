//! Own test binary: the Prometheus recorder is process-global.

use crate::common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use oauth_server::{
    app::{self, AppState},
    build_info, metrics,
};
use tower::ServiceExt;

#[tokio::test]
async fn requests_are_counted_with_bounded_labels() {
    let handle = metrics::install().unwrap();
    // The apex looks its `apex` tenant up (there is none: 404).
    let (_db, conn, config) = common::migrated_db().await;
    let app = app::router(AppState::new(conn, config, true), common::no_web_dist());
    common::get(&app, "/healthz").await;
    common::get(&app, "/healthz").await;
    // On the apex without an apex tenant: both 404.
    let apex = common::PUBLIC_URL;
    common::get(&app, &format!("{apex}/admin/users")).await;
    common::get(&app, &format!("{apex}/no/such/file.js")).await;
    // A realm path is counted under the route it was stripped to.
    common::get(&app, &format!("{apex}/realms/acme/admin/users")).await;
    let custom = Request::builder()
        .method("XYZZY1")
        .uri("/healthz")
        .body(Body::empty())
        .unwrap();
    app.clone().oneshot(custom).await.unwrap();

    metrics::login("success");
    metrics::token_issued("authorization_code", "jwt");
    metrics::token_error("invalid_grant");
    metrics::client_auth_limited("token");

    let (status, body) = common::get(&metrics::router(handle), "/metrics").await;
    assert!(
        body.contains(r#"oauth_logins_total{outcome="success"} 1"#),
        "{body}"
    );
    assert!(
        body.contains(r#"oauth_tokens_issued_total{grant="authorization_code",format="jwt"} 1"#),
        "{body}"
    );
    assert!(
        body.contains(r#"oauth_token_errors_total{error="invalid_grant"} 1"#),
        "{body}"
    );
    assert!(
        body.contains(r#"oauth_client_auth_rate_limited_total{endpoint="token"} 1"#),
        "{body}"
    );
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains(r#"http_requests_total{method="GET",path="/healthz",status="200"} 2"#),
        "{body}"
    );
    // The route template, never the raw path.
    assert!(body.contains(r#"path="/admin/{*rest}""#), "{body}");
    // (Not just "users": the recorder is process-global and other tests'
    // requests, e.g. `/api/v1/users/{id}/…`, land in it too.)
    assert!(!body.contains("/admin/users"), "{body}");
    // Fallback traffic is recorded under one bounded path value.
    assert!(
        body.contains(r#"http_requests_total{method="GET",path="unmatched",status="404"} 1"#),
        "{body}"
    );
    assert!(!body.contains("file.js"), "{body}");
    assert!(
        !body.contains("/realms/") && !body.contains("acme"),
        "{body}"
    );
    // Extension methods collapse into "other".
    assert!(body.contains(r#"method="other""#), "{body}");
    assert!(!body.contains("XYZZY1"), "{body}");
    assert!(body.contains("http_request_duration_seconds"), "{body}");
    // Set once by `install`: one series of build constants.
    let build = format!(
        r#"oauth_build_info{{version="{}",commit="{}"}} 1"#,
        build_info::VERSION,
        build_info::COMMIT
    );
    assert!(body.contains(&build), "{body}");
}
