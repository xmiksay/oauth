//! Case-insensitive uniqueness of user emails and group names: 0.3.0 had
//! `lower()` expression unique indexes; 0.4.0 stores the fold in
//! `users.email_key` / `groups.display_name_key` under plain UNIQUE keys.
//! Every write path fills the key (the entities' `before_save`), so the
//! keys always match and a case variant is refused everywhere: management
//! API create and PATCH, `oauth apply`, bootstrap. (Federation JIT and the
//! email change flow check the keys in `federation_login` / `email_links`.)

use crate::common::{
    flow::Fixture,
    keys::assert_normalized,
    mgmt::{call, mint_user_token, post, user_with_roles},
};
use axum::http::{Method, StatusCode};
use entity::{enums::DirectoryRole, groups};
use oauth_server::{
    bootstrap, directory,
    provision::{self, Options},
};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::json;

async fn admin(f: &Fixture) -> String {
    let ua = user_with_roles(
        &f.db,
        f.tenant.id,
        "keys-admin@example.com",
        &[DirectoryRole::UserAdmin],
    )
    .await;
    mint_user_token(&f.db, &f.config, &f.tenant, &ua).await
}

#[tokio::test]
async fn user_emails_are_unique_ignoring_case_on_every_path() {
    let f = Fixture::new().await;
    let token = admin(&f).await;
    let body = json!({ "email": "Žofie.Nová@Example.CZ", "display_name": "Žofie" });
    let (status, zofie) = post(&f, &token, "/api/v1/users", body).await;
    assert_eq!(status, StatusCode::CREATED, "{zofie}");
    let body = json!({ "email": "žofie.nová@example.cz", "display_name": "Dup" });
    let (status, out) = post(&f, &token, "/api/v1/users", body).await;
    assert_eq!(status, StatusCode::CONFLICT, "{out}");

    let body = json!({ "email": "Other@Example.com", "display_name": "Other" });
    let (status, other) = post(&f, &token, "/api/v1/users", body).await;
    assert_eq!(status, StatusCode::CREATED, "{other}");
    let path = format!("/api/v1/users/{}", other["user"]["id"].as_str().unwrap());
    let taken = json!({ "email": "ŽOFIE.NOVÁ@example.cz" });
    let (status, out) = call(&f.app, Method::PATCH, &path, Some(&token), Some(&taken)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{out}");
    let moved = json!({ "email": "Renamed@Example.COM" });
    let (status, out) = call(&f.app, Method::PATCH, &path, Some(&token), Some(&moved)).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let found = directory::find_user_by_email(&f.db, f.tenant.id, "renamed@example.com")
        .await
        .unwrap();
    assert_eq!(
        found.map(|u| u.email),
        Some("Renamed@Example.COM".to_owned())
    );

    // `oauth apply` matches users by the key, so a case variant is the same
    // user (updated, not duplicated).
    let yaml = "tenant: contoso\nusers:\n  - { email: RENAMED@example.com, display_name: R2 }\n  \
                - { email: New.Person@Example.com, display_name: New }\n";
    let spec = provision::parse(yaml).unwrap();
    provision::run(
        &f.db,
        &f.config,
        &spec,
        &Options { dry_run: false },
        &|_| None,
    )
    .await
    .unwrap();
    let renamed = directory::find_user_by_email(&f.db, f.tenant.id, "renamed@EXAMPLE.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(renamed.display_name, "R2");

    // Bootstrap's Global Admin.
    let opts = bootstrap::Options {
        admin_email: Some("Root@Example.COM".into()),
        ..Default::default()
    };
    bootstrap::run(&f.db, &f.config, &opts).await.unwrap();
    let system = directory::find_system_tenant(&f.db).await.unwrap().unwrap();
    let root = directory::find_user_by_email(&f.db, system.id, "root@example.com")
        .await
        .unwrap();
    assert!(root.is_some());
    assert_normalized(&f.db).await;
}

#[tokio::test]
async fn group_names_are_unique_ignoring_case_on_every_path() {
    let f = Fixture::new().await;
    let token = admin(&f).await;
    let (status, ops) = post(
        &f,
        &token,
        "/api/v1/groups",
        json!({ "display_name": "Účetní" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ops}");
    let (status, out) = post(
        &f,
        &token,
        "/api/v1/groups",
        json!({ "display_name": "ÚČETNÍ" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{out}");
    let (status, dev) = post(
        &f,
        &token,
        "/api/v1/groups",
        json!({ "display_name": "Dev" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dev}");
    let path = format!("/api/v1/groups/{}", dev["id"].as_str().unwrap());
    let taken = json!({ "display_name": "účetní" });
    let (status, out) = call(&f.app, Method::PATCH, &path, Some(&token), Some(&taken)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{out}");
    let renamed = json!({ "display_name": "Developers" });
    let (status, out) = call(&f.app, Method::PATCH, &path, Some(&token), Some(&renamed)).await;
    assert_eq!(status, StatusCode::OK, "{out}");

    // Apply finds groups by the key: a case variant updates, a new name
    // creates, and a rename by case only keeps one row.
    let yaml = "tenant: contoso\ngroups:\n  - { display_name: DEVELOPERS, description: d }\n  \
                - { display_name: Ops Team }\n";
    let spec = provision::parse(yaml).unwrap();
    provision::run(
        &f.db,
        &f.config,
        &spec,
        &Options { dry_run: false },
        &|_| None,
    )
    .await
    .unwrap();
    let developers = groups::Entity::find()
        .filter(groups::Column::TenantId.eq(f.tenant.id))
        .filter(groups::Column::DisplayNameKey.eq("developers"))
        .all(&f.db)
        .await
        .unwrap();
    assert_eq!(developers.len(), 1);
    assert_eq!(developers[0].description.as_deref(), Some("d"));
    assert_normalized(&f.db).await;
}
