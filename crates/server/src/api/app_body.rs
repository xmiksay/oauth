//! The create / update body of `/api/v1/applications` and its validation.

use entity::{
    applications,
    enums::{
        AccessTokenFormat, AppMfaPolicy, ClientType, GroupsClaimFormat, IdTokenGroups,
        IdTokenRoles, SigningAlg,
    },
};
use sea_orm::{ActiveEnum, ActiveValue};
use serde::{Deserialize, Deserializer};

use super::{
    app_rules::{ACCESS_TTL, refresh_ttl},
    set_changed, validate,
};
use crate::{
    directory::display_name,
    error::{AppError, AppResult},
    oidc::redirect,
};

/// `Some(None)` = explicit `null` (clear), `None` = absent (keep).
pub(crate) fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

/// Create and update body. `client_id` / `client_type` are create-only.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppBody {
    pub client_id: Option<String>,
    pub client_type: Option<String>,
    pub display_name: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub post_logout_redirect_uris: Option<Vec<String>>,
    pub web_origins: Option<Vec<String>>,
    #[serde(default, deserialize_with = "nullable")]
    pub identifier_uri: Option<Option<String>>,
    pub access_token_format: Option<String>,
    pub signing_alg: Option<String>,
    pub groups_claim_format: Option<String>,
    pub id_token_groups: Option<String>,
    pub id_token_roles: Option<String>,
    pub assignment_required: Option<bool>,
    pub access_token_ttl_secs: Option<i32>,
    pub refresh_token_ttl_secs: Option<i32>,
    pub device_code_enabled: Option<bool>,
    pub pkce_required: Option<bool>,
    pub allow_localhost_redirect: Option<bool>,
    pub mfa_policy: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    pub backchannel_logout_uri: Option<Option<String>>,
    pub backchannel_logout_session_required: Option<bool>,
}

pub(crate) fn parse<E: ActiveEnum<Value = String>>(
    raw: &str,
    field: &str,
    allowed: &str,
) -> AppResult<E> {
    E::try_from_value(&raw.to_owned())
        .map_err(|_| AppError::BadRequest(format!("{field} must be one of: {allowed}")))
}

/// Only a confidential client may skip PKCE: it still proves itself with its
/// secret at the token endpoint, a public client has nothing else.
/// `client_type` is fixed at creation, so this is the only place a public
/// client could end up without PKCE (the DB CHECK backs it up).
pub(crate) fn pkce_setting(client_type: ClientType, required: bool) -> AppResult<()> {
    if !required && client_type == ClientType::Public {
        return Err(AppError::BadRequest(
            "pkce_required can only be false for confidential clients".into(),
        ));
    }
    Ok(())
}

/// `http://localhost` redirect URIs are a native-app escape hatch (RFC 8252
/// §8.3 prefers the loopback IP), so only public clients may opt in; a
/// confidential client can register `127.0.0.1` (the DB CHECK backs it up).
/// Turning it off is refused while (the resulting) redirect or post-logout
/// URIs still use `http://localhost`.
pub(crate) fn localhost_setting(
    client_type: ClientType,
    allow: bool,
    uri_lists: [&[String]; 2],
) -> AppResult<()> {
    if allow && client_type != ClientType::Public {
        return Err(AppError::BadRequest(
            "allow_localhost_redirect can only be true for public clients".into(),
        ));
    }
    if !allow
        && let Some(uri) = uri_lists
            .iter()
            .flat_map(|uris| uris.iter())
            .find(|uri| redirect::is_http_localhost(uri))
    {
        return Err(AppError::BadRequest(format!(
            "allow_localhost_redirect can't be false while `{uri}` is registered; remove it first"
        )));
    }
    Ok(())
}

/// The current value of a set or loaded column (`None` when not set).
fn current<V: Into<sea_orm::Value> + Clone>(slot: &ActiveValue<V>) -> Option<V> {
    slot.try_as_ref().cloned()
}

/// Validates the settable fields and applies those whose value differs from
/// `row`; returns the changed names (unchanged values sent back are ignored,
/// so built-in / privileged-app rules only see real changes).
/// `allow_http_loopback` admits plain-http loopback back-channel URIs.
pub(crate) fn apply(
    row: &mut applications::ActiveModel,
    body: &AppBody,
    client_id: &str,
    client_type: ClientType,
    allow_http_loopback: bool,
) -> AppResult<Vec<&'static str>> {
    // URIs are checked against the resulting setting, so one request can
    // enable it and add an `http://localhost` URI together.
    let allow_localhost = body
        .allow_localhost_redirect
        .or_else(|| current(&row.allow_localhost_redirect))
        .unwrap_or(false);
    let mut fields = Vec::new();
    let mut mark = |changed: bool, name: &'static str| {
        if changed {
            fields.push(name);
        }
    };
    if let Some(name) = &body.display_name {
        let name = display_name(name, "application")?;
        mark(set_changed(&mut row.display_name, name), "display_name");
    }
    if let Some(uris) = &body.redirect_uris {
        validate::redirect_uris(uris, "redirect_uris", allow_localhost)?;
        mark(
            set_changed(&mut row.redirect_uris, uris.clone().into()),
            "redirect_uris",
        );
    }
    if let Some(uris) = &body.post_logout_redirect_uris {
        validate::redirect_uris(uris, "post_logout_redirect_uris", allow_localhost)?;
        mark(
            set_changed(&mut row.post_logout_redirect_uris, uris.clone().into()),
            "post_logout_redirect_uris",
        );
    }
    if let Some(origins) = &body.web_origins {
        validate::web_origins(origins)?;
        mark(
            set_changed(&mut row.web_origins, origins.clone().into()),
            "web_origins",
        );
    }
    if let Some(uri) = &body.identifier_uri {
        if let Some(uri) = uri {
            validate::identifier_uri(uri, client_id)?;
        }
        mark(
            set_changed(&mut row.identifier_uri, uri.clone()),
            "identifier_uri",
        );
    }
    if let Some(raw) = &body.access_token_format {
        let format: AccessTokenFormat = parse(raw, "access_token_format", "jwt, opaque")?;
        mark(
            set_changed(&mut row.access_token_format, format),
            "access_token_format",
        );
    }
    if let Some(raw) = &body.signing_alg {
        let alg: SigningAlg = parse(raw, "signing_alg", "RS256, ES256")?;
        mark(set_changed(&mut row.signing_alg, alg), "signing_alg");
    }
    if let Some(raw) = &body.groups_claim_format {
        let format: GroupsClaimFormat = parse(raw, "groups_claim_format", "id, name")?;
        mark(
            set_changed(&mut row.groups_claim_format, format),
            "groups_claim_format",
        );
    }
    if let Some(raw) = &body.id_token_groups {
        let groups: IdTokenGroups = parse(raw, "id_token_groups", "none, all, assigned")?;
        mark(
            set_changed(&mut row.id_token_groups, groups),
            "id_token_groups",
        );
    }
    if let Some(raw) = &body.id_token_roles {
        let roles: IdTokenRoles = parse(raw, "id_token_roles", "none, assigned")?;
        mark(
            set_changed(&mut row.id_token_roles, roles),
            "id_token_roles",
        );
    }
    if let Some(required) = body.assignment_required {
        mark(
            set_changed(&mut row.assignment_required, required),
            "assignment_required",
        );
    }
    if let Some(ttl) = body.access_token_ttl_secs {
        if !ACCESS_TTL.contains(&ttl) {
            return Err(AppError::BadRequest(
                "access_token_ttl_secs must be 300-86400".into(),
            ));
        }
        mark(
            set_changed(&mut row.access_token_ttl_secs, ttl),
            "access_token_ttl_secs",
        );
    }
    if let Some(ttl) = body.refresh_token_ttl_secs {
        refresh_ttl(client_type, ttl)?;
        mark(
            set_changed(&mut row.refresh_token_ttl_secs, ttl),
            "refresh_token_ttl_secs",
        );
    }
    if let Some(enabled) = body.device_code_enabled {
        mark(
            set_changed(&mut row.device_code_enabled, enabled),
            "device_code_enabled",
        );
    }
    if let Some(required) = body.pkce_required {
        pkce_setting(client_type, required)?;
        mark(
            set_changed(&mut row.pkce_required, required),
            "pkce_required",
        );
    }
    if let Some(allow) = body.allow_localhost_redirect {
        let redirect_uris = current(&row.redirect_uris).unwrap_or_default();
        let logout_uris = current(&row.post_logout_redirect_uris).unwrap_or_default();
        localhost_setting(client_type, allow, [&redirect_uris, &logout_uris])?;
        mark(
            set_changed(&mut row.allow_localhost_redirect, allow),
            "allow_localhost_redirect",
        );
    }
    // An app can only tighten the tenant's policy, so `optional` isn't one.
    if let Some(raw) = &body.mfa_policy {
        let policy: AppMfaPolicy = parse(raw, "mfa_policy", "inherit, required")?;
        mark(set_changed(&mut row.mfa_policy, policy), "mfa_policy");
    }
    if let Some(uri) = &body.backchannel_logout_uri {
        if let Some(uri) = uri {
            validate::backchannel_logout_uri(uri, allow_http_loopback)?;
        }
        mark(
            set_changed(&mut row.backchannel_logout_uri, uri.clone()),
            "backchannel_logout_uri",
        );
    }
    if let Some(required) = body.backchannel_logout_session_required {
        mark(
            set_changed(&mut row.backchannel_logout_session_required, required),
            "backchannel_logout_session_required",
        );
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_confidential_clients_may_skip_pkce() {
        assert!(pkce_setting(ClientType::Confidential, false).is_ok());
        assert!(pkce_setting(ClientType::Confidential, true).is_ok());
        assert!(pkce_setting(ClientType::Public, true).is_ok());
        assert!(matches!(
            pkce_setting(ClientType::Public, false),
            Err(AppError::BadRequest(_))
        ));
    }

    #[test]
    fn localhost_redirects_only_for_public_clients_and_consistent_uris() {
        let none: &[String] = &[];
        let ip: &[String] = &["http://127.0.0.1/cb".to_owned()];
        let local: &[String] = &["http://localhost:8085/cb".to_owned()];
        assert!(localhost_setting(ClientType::Public, true, [local, local]).is_ok());
        assert!(localhost_setting(ClientType::Public, false, [ip, none]).is_ok());
        assert!(localhost_setting(ClientType::Confidential, false, [ip, none]).is_ok());
        for (client_type, allow, lists) in [
            (ClientType::Confidential, true, [none, none]),
            (ClientType::Public, false, [local, none]),
            (ClientType::Public, false, [ip, local]),
        ] {
            assert!(matches!(
                localhost_setting(client_type, allow, lists),
                Err(AppError::BadRequest(_))
            ));
        }
    }
}
