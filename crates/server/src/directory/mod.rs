//! Directory service: tenants, users and directory roles as plain functions
//! over a connection or transaction. HTTP handlers (`api`) map
//! [`DirectoryError`] into [`AppError`].

mod address;
mod apex_tenant;
pub mod builtin_apps;
pub mod nesting;
pub mod password;
mod retired_slugs;
pub mod slug;
mod system_tenant;
mod tenants;
mod users;

use crate::error::AppError;

pub use address::{CREATABLE_PLACEMENTS, TenantAddress, host_still_valid, parse_placement};
pub use apex_tenant::adopt as adopt_apex_tenant;

pub use retired_slugs::{
    ensure_not_retired as ensure_slug_not_retired, servable as servable_tenant,
};
pub use system_tenant::{SlugOutcome, Via as SlugVia, reconcile_slug as reconcile_system_slug};
pub(crate) use tenants::create_system_tenant;
pub use tenants::{
    NewTenant, TenantKeys, create_tenant, create_tenant_placed, find_system_tenant,
    find_tenant_by_slug, generate_tenant_keys, insert_tenant, invalid_enabled_hosts,
    invalid_enabled_slugs,
};
pub use users::{
    NewUser, assign_directory_role, create_user, delete_user, find_user_by_email, normalize_email,
    revoke_credentials, set_password, set_password_keeping,
};

#[derive(Debug, thiserror::Error)]
pub enum DirectoryError {
    /// Input failed validation; the message is safe to show to the caller.
    #[error("{0}")]
    Invalid(String),
    #[error("tenant slug `{0}` is already taken")]
    SlugTaken(String),
    #[error("host `{0}` already has a custom root tenant")]
    HostTaken(String),
    #[error("a user with email `{0}` already exists in this tenant")]
    EmailTaken(String),
    #[error("not found")]
    NotFound,
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl From<DirectoryError> for AppError {
    fn from(err: DirectoryError) -> Self {
        match err {
            DirectoryError::Invalid(msg) => Self::BadRequest(msg),
            DirectoryError::SlugTaken(_)
            | DirectoryError::HostTaken(_)
            | DirectoryError::EmailTaken(_) => Self::Conflict(err.to_string()),
            DirectoryError::NotFound => Self::NotFound,
            DirectoryError::Internal(err) => Self::Internal(err),
        }
    }
}

pub(crate) use crate::db::errors::{violates_any_unique, violates_foreign_key, violates_unique};

/// Invisible formatting characters (Unicode `Cf`) usable for spoofing:
/// bidi overrides/isolates (e.g. U+202E flips displayed text) and zero-width
/// characters. Not the whole `Cf` category — std has no such check and a
/// table crate isn't worth it — but the ones that matter for display.
const INVISIBLE_FORMAT_CHARS: &[(char, char)] = &[
    ('\u{00AD}', '\u{00AD}'), // soft hyphen
    ('\u{061C}', '\u{061C}'), // Arabic letter mark
    ('\u{180E}', '\u{180E}'), // Mongolian vowel separator
    ('\u{200B}', '\u{200F}'), // zero-width space/(non-)joiner, LRM, RLM
    ('\u{202A}', '\u{202E}'), // bidi embeddings and overrides
    ('\u{2060}', '\u{2064}'), // word joiner, invisible operators
    ('\u{2066}', '\u{206F}'), // bidi isolates, deprecated format chars
    ('\u{FEFF}', '\u{FEFF}'), // zero-width no-break space / BOM
    ('\u{FFF9}', '\u{FFFB}'), // interlinear annotation
];

fn is_invisible_format(c: char) -> bool {
    INVISIBLE_FORMAT_CHARS
        .iter()
        .any(|&(lo, hi)| (lo..=hi).contains(&c))
}

/// Rejects control characters (NUL can't be stored in Postgres `text` and
/// would surface as a 500) and invisible formatting characters (spoofing).
pub fn reject_control_chars(value: &str, what: &str) -> Result<(), DirectoryError> {
    if value
        .chars()
        .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(DirectoryError::Invalid(format!(
            "{what} must not contain control characters or invisible formatting characters"
        )));
    }
    Ok(())
}

/// Trims and bounds a human-readable name.
pub fn display_name(raw: &str, what: &str) -> Result<String, DirectoryError> {
    let name = raw.trim();
    reject_control_chars(name, &format!("{what} display name"))?;
    if name.is_empty() || name.chars().count() > 256 {
        return Err(DirectoryError::Invalid(format!(
            "{what} display name must be 1-256 characters"
        )));
    }
    Ok(name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_map_to_client_safe_app_errors() {
        assert!(matches!(
            AppError::from(DirectoryError::Invalid("x".into())),
            AppError::BadRequest(_)
        ));
        assert!(matches!(
            AppError::from(DirectoryError::SlugTaken("x".into())),
            AppError::Conflict(_)
        ));
        assert!(matches!(
            AppError::from(DirectoryError::EmailTaken("x".into())),
            AppError::Conflict(_)
        ));
        assert!(matches!(
            AppError::from(DirectoryError::NotFound),
            AppError::NotFound
        ));
        assert!(matches!(
            AppError::from(DirectoryError::Internal(anyhow::anyhow!("db down"))),
            AppError::Internal(_)
        ));
    }

    #[test]
    fn display_names_are_trimmed_and_bounded() {
        assert_eq!(display_name("  Contoso ", "tenant").unwrap(), "Contoso");
        // Ordinary non-ASCII text stays allowed.
        assert!(display_name("Žofie Nováková 東京", "user").is_ok());
        assert!(display_name("   ", "tenant").is_err());
        assert!(display_name(&"x".repeat(257), "tenant").is_err());
        // Chars, not bytes: the old DB CHECK's bounds, exactly.
        assert!(display_name(&"Ž".repeat(256), "tenant").is_ok());
        assert!(display_name("x", "tenant").is_ok());
        for bad in [
            "a\0b",
            "line\nbreak",
            "tab\there",
            "esc\u{1b}",
            "admin\u{202E}nimda",
            "zero\u{200B}width",
            "bom\u{FEFF}",
            "isolate\u{2066}x",
        ] {
            let err = display_name(bad, "tenant").unwrap_err();
            assert!(
                err.to_string().contains("control characters"),
                "{bad:?}: {err}"
            );
        }
    }
}
