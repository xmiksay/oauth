//! Lines of a bootstrap [`super::Report`]: the text output prints them all
//! (warnings prefixed `WARNING: `), the JSON output collects the warnings.

use super::{Admin, AdminOutcome, Report, provisioning, takeover::Takeover};
use crate::directory::builtin_apps::{ROLE_READ_ALL, ROLE_READ_WRITE_ALL};

pub(super) enum Line {
    Info(String),
    Warning(String),
}

pub(super) fn lines(report: &Report) -> Vec<Line> {
    let slug = &report.tenant_slug;
    let mut out = vec![Line::Info(if report.tenant_created {
        format!("Created tenant `{slug}`.")
    } else {
        format!("Tenant `{slug}` already exists.")
    })];
    if let Some(a) = &report.admin {
        admin(&mut out, a);
    }
    if let Some(p) = &report.provisioning {
        provisioning(&mut out, p);
    }
    out
}

fn admin(out: &mut Vec<Line>, admin: &Admin) {
    let email = &admin.email;
    match &admin.outcome {
        AdminOutcome::Created { password } => {
            out.push(Line::Info(format!("Created Global Admin {email}.")));
            out.push(one_time_password_notice(password.expose()));
        }
        AdminOutcome::PasswordReset { password } => {
            out.push(Line::Info(format!("Reset the password of {email}.")));
            out.push(one_time_password_notice(password.expose()));
        }
        AdminOutcome::Unchanged => out.push(Line::Info(format!(
            "Global Admin {email} already exists; password unchanged \
             (pass --reset-password to issue a new one-time password)."
        ))),
    }
    if admin.disabled {
        out.push(Line::Warning(format!(
            "{email} is disabled and cannot sign in."
        )));
    }
}

fn provisioning(out: &mut Vec<Line>, p: &provisioning::Outcome) {
    let id = &p.client_id;
    out.push(match (p.created, p.adopted) {
        (true, _) => Line::Info(format!("Created provisioning app `{id}`.")),
        (false, None) => Line::Info(format!("Provisioning app `{id}` already exists.")),
        (false, Some(t)) => Line::Warning(takeover_warning(id, t)),
    });
    // An existing app changing its management API role is never routine:
    // an admin may have given the role to a third-party app.
    let line = |text: String| {
        if p.created {
            Line::Info(text)
        } else {
            Line::Warning(text)
        }
    };
    if p.role_assigned {
        out.push(line(format!(
            "Assigned management API role {} to `{id}`.",
            p.role
        )));
    }
    if let Some(removed) = p.role_removed {
        out.push(line(format!(
            "Removed management API role {removed} from `{id}`."
        )));
    }
    out.push(Line::Info(match &p.secret {
        Some(secret) => format!("Client secret (shown only now):\n{}", secret.expose()),
        None => "Secret unchanged (pass --rotate-secret to issue a new one).".into(),
    }));
}

fn takeover_warning(id: &str, t: Takeover) -> String {
    match t {
        Takeover::NoRole => format!("adopted existing app `{id}` as the provisioning app."),
        Takeover::Upgrade => format!(
            "upgraded existing app `{id}` from {ROLE_READ_ALL} \
             to {ROLE_READ_WRITE_ALL} (--adopt-app)."
        ),
        Takeover::Downgrade => format!(
            "downgraded existing app `{id}`, which bootstrap did not make, \
             from {ROLE_READ_WRITE_ALL} to {ROLE_READ_ALL} (--adopt-app)."
        ),
        Takeover::RotateSecret => format!(
            "issuing a secret for existing app `{id}`, which bootstrap \
             did not make (--adopt-app)."
        ),
    }
}

fn one_time_password_notice(password: &str) -> Line {
    Line::Info(format!(
        "One-time password (shown only now; must be changed at first sign-in):\n{password}"
    ))
}
