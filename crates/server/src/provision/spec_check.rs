//! [`Spec::check`]: the rules of a tenant file the database can't check
//! before the first write.

use std::collections::HashSet;

use anyhow::bail;

use super::{ENV_PREFIX, Spec};

/// A `*_env` value: `OAUTH_APPLY_` + upper-case letters, digits and `_`.
fn check_env_name(var: &str, what: &str) -> anyhow::Result<()> {
    let ok = var.strip_prefix(ENV_PREFIX).is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    });
    if !ok {
        bail!(
            "{what}: environment variable `{var}` must be named `{ENV_PREFIX}` followed by \
             A-Z, 0-9 or `_` (the server's own variables are never read)"
        );
    }
    Ok(())
}

/// Errors on the first value seen twice (after `key`).
fn unique<'a, T>(
    items: impl IntoIterator<Item = &'a T>,
    key: impl Fn(&T) -> String,
    what: &str,
) -> anyhow::Result<()>
where
    T: 'a + ?Sized,
{
    let mut seen = HashSet::new();
    for item in items {
        let k = key(item);
        if !seen.insert(k.clone()) {
            bail!("duplicate {what} `{k}`");
        }
    }
    Ok(())
}

impl Spec {
    /// Rules the database can't check before the first write: duplicates
    /// (an apply would otherwise fight itself), one principal per
    /// assignment, `*_env` names and settings that only make sense
    /// together.
    pub(super) fn check(&self) -> anyhow::Result<()> {
        unique(&self.users, |u| u.email.trim().to_lowercase(), "user")?;
        for user in &self.users {
            let what = format!("user `{}`", user.email.trim());
            match &user.password_env {
                Some(var) => check_env_name(var, &what)?,
                None if user.must_change_password.is_some() => {
                    bail!("{what}: `must_change_password` needs `password_env`")
                }
                None => {}
            }
        }
        for idp in &self.identity_providers {
            if let Some(var) = &idp.client_secret_env {
                check_env_name(var, &format!("identity provider `{}`", idp.name))?;
            }
        }
        unique(
            &self.groups,
            |g| g.display_name.trim().to_lowercase(),
            "group",
        )?;
        // Trimmed like `idp_validate::name` stores it (unique per tenant,
        // case-sensitive), so padded copies can't overwrite each other.
        unique(
            &self.identity_providers,
            |i| i.name.trim().to_owned(),
            "identity provider",
        )?;
        unique(&self.applications, |a| a.client_id.clone(), "application")?;
        for app in &self.applications {
            let id = &app.client_id;
            if let Some(var) = &app.client_secret_env {
                let what = format!("application `{id}`");
                check_env_name(var, &what)?;
                if app.client_type.as_deref() == Some("public") {
                    bail!("{what}: public clients can't have a `client_secret_env`");
                }
            }
            unique(
                &app.scopes,
                |s| s.value.clone(),
                &format!("scope of `{id}`"),
            )?;
            unique(&app.roles, |r| r.value.clone(), &format!("role of `{id}`"))?;
            unique(
                &app.required_permissions,
                |p| format!("{} {} {}", p.resource, p.kind, p.value),
                &format!("required permission of `{id}`"),
            )?;
        }
        for group in &self.groups {
            let of = &group.display_name;
            unique(
                group.member_users(),
                |m| m.trim().to_lowercase(),
                &format!("member of `{of}`"),
            )?;
            unique(
                group.member_groups(),
                |g| g.trim().to_lowercase(),
                &format!("member group of `{of}`"),
            )?;
        }
        unique(
            &self.directory_roles,
            |d| format!("{} {}", d.user.trim().to_lowercase(), d.role),
            "directory role",
        )?;
        for a in &self.role_assignments {
            let set = [&a.user, &a.group, &a.application]
                .iter()
                .filter(|p| p.is_some())
                .count();
            if set != 1 {
                bail!(
                    "role assignment of `{}` on `{}` needs exactly one of user, group, application",
                    a.role,
                    a.resource
                );
            }
        }
        unique(
            &self.admin_consents,
            |c| format!("{} -> {}", c.client, c.resource),
            "admin consent",
        )?;
        Ok(())
    }
}
