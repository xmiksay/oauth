//! `oauth apply` with member groups: create, dry run, adopt, prune, turn a
//! nesting around, and the cycle check.

use crate::common::{
    flow::Fixture,
    nesting::{admin, nested},
};
use entity::{enums::ActorType, group_nestings};
use oauth_server::{
    directory::nesting::CYCLE,
    provision::{self, Options, Report},
};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

async fn apply(f: &Fixture, yaml: &str, dry_run: bool) -> anyhow::Result<Report> {
    let spec = provision::parse(yaml)?;
    provision::run(&f.db, &f.config, &spec, &Options { dry_run }, &|_| None).await
}

/// `(parent, member, managed)` by group name.
async fn edges(f: &Fixture) -> Vec<(String, String, bool)> {
    let names = entity::groups::Entity::find().all(&f.db).await.unwrap();
    let name = |id| {
        names
            .iter()
            .find(|g| g.id == id)
            .map(|g| g.display_name.clone())
            .unwrap()
    };
    let mut out: Vec<_> = group_nestings::Entity::find()
        .all(&f.db)
        .await
        .unwrap()
        .into_iter()
        .map(|e| (name(e.group_id), name(e.member_group_id), e.managed))
        .collect();
    out.sort();
    out
}

fn edge(parent: &str, member: &str, managed: bool) -> (String, String, bool) {
    (parent.into(), member.into(), managed)
}

const FILE: &str = r"
tenant: contoso
groups:
  - display_name: Platform
    members: [ann@example.com]
  - display_name: K8s admins
    members: [{ group: Platform }]
  - display_name: Vault admins
    members: [{ group: platform }, { group: Approvers }]
";

#[tokio::test]
async fn member_groups_apply_dry_run_and_prune() {
    let f = Fixture::new().await;
    let report = apply(&f, FILE, true).await.unwrap();
    for line in [
        "+ member group Platform of K8s admins",
        "+ member group Platform of Vault admins",
        "+ member group Approvers of Vault admins",
    ] {
        assert!(
            report.changes.iter().any(|c| c == line),
            "{line}: {report:#?}"
        );
    }
    assert!(edges(&f).await.is_empty(), "a dry run writes nothing");

    let report = apply(&f, FILE, false).await.unwrap();
    assert_eq!(report.changes.len(), 7, "{report:#?}");
    assert_eq!(
        edges(&f).await,
        [
            edge("K8s admins", "Platform", true),
            edge("Vault admins", "Approvers", true),
            edge("Vault admins", "Platform", true),
        ]
    );
    let events = entity::audit_events::Entity::find()
        .filter(entity::audit_events::Column::EventType.eq("group.member_group_add"))
        .all(&f.db)
        .await
        .unwrap();
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|e| e.actor_type == ActorType::Apply));
    assert!(apply(&f, FILE, false).await.unwrap().changes.is_empty());

    // An edge added through the API is adopted once the file lists it, and
    // one the file doesn't list is left alone.
    let token = admin(&f).await;
    let names = entity::groups::Entity::find().all(&f.db).await.unwrap();
    let id = |n: &str| names.iter().find(|g| g.display_name == n).unwrap().id;
    nested(&f, &token, id("K8s admins"), f.group).await;
    nested(&f, &token, id("Platform"), id("Approvers")).await;
    let next = r"
tenant: contoso
groups:
  - display_name: Platform
    members: [ann@example.com, { group: Approvers }]
  - display_name: K8s admins
  - display_name: Vault admins
    members: [{ group: Platform }]
";
    let report = apply(&f, next, false).await.unwrap();
    for line in [
        "- member group Platform of K8s admins",
        "- member group Approvers of Vault admins",
        "~ member group Approvers of Platform: adopted",
    ] {
        assert!(
            report.changes.iter().any(|c| c == line),
            "{line}: {report:#?}"
        );
    }
    assert_eq!(
        edges(&f).await,
        [
            edge("K8s admins", "Approvers", false),
            edge("Platform", "Approvers", true),
            edge("Vault admins", "Platform", true),
        ]
    );
    // Pruning a managed group drops its edges with it.
    let last = "tenant: contoso\ngroups:\n  - display_name: K8s admins\n";
    apply(&f, last, false).await.unwrap();
    assert_eq!(edges(&f).await, [edge("K8s admins", "Approvers", false)]);
}

#[tokio::test]
async fn a_file_may_turn_a_nesting_around() {
    let f = Fixture::new().await;
    let down = "tenant: contoso\ngroups:\n  - { display_name: A, members: [{ group: B }] }\n  - display_name: B\n";
    apply(&f, down, false).await.unwrap();
    let up = "tenant: contoso\ngroups:\n  - display_name: A\n  - { display_name: B, members: [{ group: A }] }\n";
    let report = apply(&f, up, false).await.unwrap();
    assert_eq!(
        report.changes,
        ["- member group B of A", "+ member group A of B"]
    );
    assert_eq!(edges(&f).await, [edge("B", "A", true)]);
}

#[tokio::test]
async fn cycles_and_unknown_groups_fail_the_whole_file() {
    let f = Fixture::new().await;
    let cyclic = "tenant: contoso\ngroups:\n  - { display_name: A, members: [{ group: B }] }\n  - { display_name: B, members: [{ group: A }] }\n";
    let err = format!("{:#}", apply(&f, cyclic, false).await.unwrap_err());
    assert!(err.contains(CYCLE), "{err}");
    let selfish = "tenant: contoso\ngroups:\n  - { display_name: A, members: [{ group: a }] }\n";
    let err = format!("{:#}", apply(&f, selfish, false).await.unwrap_err());
    assert!(err.contains(CYCLE), "{err}");
    assert!(
        entity::groups::Entity::find()
            .filter(entity::groups::Column::DisplayName.eq("A"))
            .one(&f.db)
            .await
            .unwrap()
            .is_none()
    );
    let unknown = "tenant: contoso\ngroups:\n  - { display_name: A, members: [{ group: Nope }] }\n";
    let err = format!("{:#}", apply(&f, unknown, false).await.unwrap_err());
    assert!(err.contains("group `Nope` not found"), "{err}");
}
