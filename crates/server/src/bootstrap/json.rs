//! `oauth bootstrap --output json`: the [`Report`] as one JSON object for
//! automation (docs/provisioning.md). Optional parts are absent, never
//! `null`. The views borrow the report and hold the plaintext secrets, so
//! they deliberately have no `Debug`.

use anyhow::Context;
use serde::Serialize;

use super::{AdminOutcome, Report, provisioning, render, takeover::Takeover};

#[derive(Serialize)]
struct View<'a> {
    tenant: TenantView<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    admin: Option<AdminView<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provisioning: Option<AppView<'a>>,
    warnings: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Created {
    Created,
    Existing,
}

#[derive(Serialize)]
struct TenantView<'a> {
    slug: &'a str,
    outcome: Created,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum AdminState {
    Created,
    PasswordReset,
    Existing,
}

#[derive(Serialize)]
struct AdminView<'a> {
    email: &'a str,
    outcome: AdminState,
    disabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    one_time_password: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum AppState {
    Created,
    Existing,
    Adopted,
}

#[derive(Serialize)]
struct AppView<'a> {
    client_id: &'a str,
    outcome: AppState,
    /// Why `--adopt-app` was needed (`outcome: adopted` only).
    #[serde(skip_serializing_if = "Option::is_none")]
    takeover: Option<&'static str>,
    role: &'static str,
    role_assigned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    role_removed: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<&'a str>,
}

fn takeover_name(t: Takeover) -> &'static str {
    match t {
        Takeover::NoRole => "no_role",
        Takeover::Upgrade => "upgrade",
        Takeover::Downgrade => "downgrade",
        Takeover::RotateSecret => "rotate_secret",
    }
}

fn app(p: &provisioning::Outcome) -> AppView<'_> {
    let outcome = match (p.created, p.adopted) {
        (true, _) => AppState::Created,
        (false, None) => AppState::Existing,
        (false, Some(_)) => AppState::Adopted,
    };
    AppView {
        client_id: &p.client_id,
        outcome,
        takeover: p.adopted.map(takeover_name),
        role: p.role,
        role_assigned: p.role_assigned,
        role_removed: p.role_removed,
        client_secret: p.secret.as_ref().map(|s| s.expose()),
    }
}

/// One line of JSON, no trailing newline. Contains the one-time password /
/// client secret when one was issued.
pub(super) fn render(report: &Report) -> anyhow::Result<String> {
    let mut warnings: Vec<String> = report
        .system_tenant_renamed
        .iter()
        .map(|r| format!("renamed the system tenant from `{}` to `{}`.", r.from, r.to))
        .collect();
    warnings.extend(render::lines(report).into_iter().filter_map(|l| match l {
        render::Line::Warning(text) => Some(text),
        render::Line::Info(_) => None,
    }));
    let admin = report.admin.as_ref().map(|a| {
        let (outcome, password) = match &a.outcome {
            AdminOutcome::Created { password } => (AdminState::Created, Some(password)),
            AdminOutcome::PasswordReset { password } => (AdminState::PasswordReset, Some(password)),
            AdminOutcome::Unchanged => (AdminState::Existing, None),
        };
        AdminView {
            email: &a.email,
            outcome,
            disabled: a.disabled,
            one_time_password: password.map(|p| p.expose()),
        }
    });
    let view = View {
        tenant: TenantView {
            slug: &report.tenant_slug,
            outcome: if report.tenant_created {
                Created::Created
            } else {
                Created::Existing
            },
        },
        admin,
        provisioning: report.provisioning.as_ref().map(app),
        warnings,
    };
    serde_json::to_string(&view).context("serializing the bootstrap report")
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use zeroize::Zeroizing;

    use super::super::{Admin, OneTimePassword, Rename};
    use super::*;

    fn secret(v: &str) -> OneTimePassword {
        OneTimePassword(Zeroizing::new(v.to_owned()))
    }

    fn parse(r: &Report) -> Value {
        serde_json::from_str(&render(r).unwrap()).unwrap()
    }

    fn report() -> Report {
        Report {
            tenant_slug: "system".into(),
            tenant_created: true,
            system_tenant_renamed: None,
            admin: None,
            provisioning: None,
        }
    }

    fn app_outcome(s: Option<&str>) -> provisioning::Outcome {
        provisioning::Outcome {
            client_id: "ci".into(),
            created: s.is_some(),
            adopted: None,
            role: "Directory.ReadWrite.All",
            role_assigned: s.is_some(),
            role_removed: None,
            secret: s.map(secret),
        }
    }

    #[test]
    fn created_admin_and_app_carry_their_secrets() {
        let mut r = report();
        r.admin = Some(Admin {
            email: "root@example.com".into(),
            outcome: AdminOutcome::Created {
                password: secret("pw-1"),
            },
            disabled: false,
        });
        r.provisioning = Some(app_outcome(Some("sec-1")));
        let text = render(&r).unwrap();
        assert!(!text.contains('\n'));
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!({
                "tenant": { "slug": "system", "outcome": "created" },
                "admin": {
                    "email": "root@example.com",
                    "outcome": "created",
                    "disabled": false,
                    "one_time_password": "pw-1",
                },
                "provisioning": {
                    "client_id": "ci",
                    "outcome": "created",
                    "role": "Directory.ReadWrite.All",
                    "role_assigned": true,
                    "client_secret": "sec-1",
                },
                "warnings": [],
            })
        );
    }

    #[test]
    fn unchanged_parts_are_present_without_secrets() {
        let mut r = report();
        r.tenant_created = false;
        r.admin = Some(Admin {
            email: "root@example.com".into(),
            outcome: AdminOutcome::Unchanged,
            disabled: false,
        });
        r.provisioning = Some(app_outcome(None));
        let v = parse(&r);
        assert_eq!(v["tenant"]["outcome"], "existing");
        assert_eq!(v["admin"]["outcome"], "existing");
        assert!(v["admin"].get("one_time_password").is_none());
        assert_eq!(v["provisioning"]["outcome"], "existing");
        assert!(v["provisioning"].get("client_secret").is_none());
        assert!(v["provisioning"].get("takeover").is_none());
        assert_eq!(v["warnings"], json!([]));

        r.admin = Some(Admin {
            email: "root@example.com".into(),
            outcome: AdminOutcome::PasswordReset {
                password: secret("pw-2"),
            },
            disabled: false,
        });
        let v = parse(&r);
        assert_eq!(v["admin"]["outcome"], "password_reset");
        assert_eq!(v["admin"]["one_time_password"], "pw-2");
    }

    #[test]
    fn absent_parts_are_omitted() {
        let v = parse(&report());
        let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["tenant", "warnings"]);
    }

    #[test]
    fn warnings_are_the_text_warnings_plus_a_rename() {
        let mut r = report();
        r.system_tenant_renamed = Some(Rename {
            from: "old".into(),
            to: "system".into(),
        });
        r.admin = Some(Admin {
            email: "root@example.com".into(),
            outcome: AdminOutcome::Unchanged,
            disabled: true,
        });
        let mut adopted = app_outcome(None);
        adopted.adopted = Some(Takeover::Downgrade);
        adopted.role = "Directory.Read.All";
        adopted.role_assigned = true;
        adopted.role_removed = Some("Directory.ReadWrite.All");
        r.provisioning = Some(adopted);
        let v = parse(&r);
        assert_eq!(v["provisioning"]["outcome"], "adopted");
        assert_eq!(v["provisioning"]["takeover"], "downgrade");
        assert_eq!(v["provisioning"]["role_removed"], "Directory.ReadWrite.All");
        let warnings: Vec<&str> = v["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap())
            .collect();
        assert_eq!(warnings.len(), 5, "{warnings:?}");
        assert_eq!(
            warnings[0],
            "renamed the system tenant from `old` to `system`."
        );
        assert_eq!(
            warnings[1],
            "root@example.com is disabled and cannot sign in."
        );
        assert!(warnings[2].starts_with("downgraded existing app `ci`"));
        assert!(warnings[3].starts_with("Assigned management API role"));
        assert!(warnings[4].starts_with("Removed management API role"));
        // Every warning of the text output, without its prefix.
        let text = r.render();
        for w in &warnings[1..] {
            assert!(text.contains(&format!("WARNING: {w}")), "{w}");
        }
    }
}
