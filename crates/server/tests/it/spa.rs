use crate::common;

use crate::common::{PUBLIC_URL, browser::send};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use oauth_server::{
    app::{self, AppState},
    build_info,
    directory::{self, NewTenant},
    headers::CONTENT_SECURITY_POLICY,
    spa,
};

fn dist_with_index() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("index.html"), "<!doctype html>SPA").expect("write index");
    std::fs::create_dir(dir.path().join("assets")).expect("mkdir assets");
    std::fs::write(dir.path().join("assets/app.js"), "console.log(1)").expect("write asset");
    dir
}

#[tokio::test]
async fn spa_areas_fall_back_to_index() {
    let dist = dist_with_index();
    let app: Router = spa::router(dist.path());
    for uri in [
        "/",
        "/login",
        "/login/totp",
        "/admin",
        "/admin/apps/123/overview",
        "/myaccount/sessions",
        "/logout",
    ] {
        let (status, body) = common::get(&app, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert!(body.contains("SPA"), "{uri}: {body}");
    }
}

#[tokio::test]
async fn static_assets_are_served_and_unknown_paths_404() {
    let dist = dist_with_index();
    let app: Router = spa::router(dist.path());
    assert_eq!(
        common::get(&app, "/assets/app.js").await,
        (StatusCode::OK, "console.log(1)".into())
    );
    // Only `/` and the SPA areas get the history fallback.
    assert_eq!(
        common::get(&app, "/oauth2/authorize").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        common::get(&app, "/assets/missing.js").await.0,
        StatusCode::NOT_FOUND
    );
}

/// Every HTML entry point names the build serving it, tenant or not.
#[tokio::test]
async fn index_carries_the_build_meta() {
    let dir = tempfile::tempdir().expect("tempdir");
    let page = "<!doctype html><html><head><title>t</title></head><body></body></html>";
    std::fs::write(dir.path().join("index.html"), page).expect("write index");
    let app: Router = spa::router(dir.path());
    let meta = format!(
        r#"<meta name="oauth-build" content="{}+{}" />"#,
        build_info::VERSION,
        build_info::COMMIT
    );
    for uri in ["/", "/index.html", "/login", "/admin/users"] {
        let (status, body) = common::get(&app, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert!(body.contains(&meta), "{uri}: {body}");
        assert!(body.contains(&format!("{meta}</head>")), "{uri}: {body}");
    }
}

#[tokio::test]
async fn missing_dist_serves_404_instead_of_crashing() {
    let app: Router = spa::router(common::no_web_dist());
    assert_eq!(common::get(&app, "/login").await.0, StatusCode::NOT_FOUND);
    assert_eq!(common::get(&app, "/").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn tenant_root_serves_the_portal_but_the_apex_still_redirects() {
    let (_pg, db, config) = common::migrated_db().await;
    let tenant = NewTenant {
        slug: "contoso",
        display_name: "Contoso",
    };
    directory::create_tenant(&db, &config, tenant)
        .await
        .unwrap();
    let dist = dist_with_index();
    let app = app::router(AppState::new(db, config, true), dist.path());

    let (status, body) = common::get(&app, "/").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("SPA"), "{body}");

    let apex = Request::get(format!("{PUBLIC_URL}/"))
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = send(&app, apex).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(
        headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
        Some("https://system.id.example.test/admin")
    );
    let other = Request::get("/").header(header::HOST, "nope.id.example.test");
    let (status, _, _) = send(&app, other.body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "unknown tenant host");
}

/// Every HTML page (all SPA entry points) carries the strict CSP; non-HTML
/// responses (static assets, JSON, redirects, 404s) carry the same policy,
/// which is harmless there.
#[tokio::test]
async fn every_response_carries_the_strict_csp() {
    let (_pg, db, config) = common::migrated_db().await;
    let tenant = NewTenant {
        slug: "contoso",
        display_name: "Contoso",
    };
    directory::create_tenant(&db, &config, tenant)
        .await
        .unwrap();
    let dist = dist_with_index();
    let app = app::router(AppState::new(db, config, true), dist.path());

    let csp = |headers: &axum::http::HeaderMap| {
        headers
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    for uri in [
        "/",
        "/index.html",
        "/login",
        "/login/totp",
        "/logout",
        "/device",
        "/myaccount",
        "/admin",
        "/admin/apps/123/overview",
    ] {
        let (status, headers, body) =
            send(&app, Request::get(uri).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert!(body.contains("SPA"), "{uri}: {body}");
        let ct = headers[header::CONTENT_TYPE].to_str().unwrap();
        assert!(ct.starts_with("text/html"), "{uri}: {ct}");
        assert_eq!(
            csp(&headers).as_deref(),
            Some(CONTENT_SECURITY_POLICY),
            "{uri}"
        );
    }

    for uri in [
        "/assets/app.js",
        "/.well-known/openid-configuration",
        "/api/v1/users",
        "/api/authn/tx/x",
        "/nope",
    ] {
        let (_, headers, _) = send(&app, Request::get(uri).body(Body::empty()).unwrap()).await;
        assert_eq!(
            csp(&headers).as_deref(),
            Some(CONTENT_SECURITY_POLICY),
            "{uri}"
        );
    }
    // Responses outside any tenant: the apex redirect and an unknown host.
    let apex = Request::get(format!("{PUBLIC_URL}/"))
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = send(&app, apex).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(csp(&headers).as_deref(), Some(CONTENT_SECURITY_POLICY));
    let other = Request::get("/").header(header::HOST, "nope.id.example.test");
    let (status, headers, _) = send(&app, other.body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(csp(&headers).as_deref(), Some(CONTENT_SECURITY_POLICY));
}
