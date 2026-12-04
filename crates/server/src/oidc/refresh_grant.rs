//! `grant_type=refresh_token`: rotation with family reuse detection and
//! optional down-scoping (RFC 6749 §6). The new refresh token keeps the
//! grant's original scopes; only the access token is narrowed — or, for
//! scopes beyond the family's grant (another resource, or more of its own),
//! minted on live consent (`mrrt`).

use std::{collections::HashMap, net::IpAddr};

use entity::{applications, enums::NotifyEvent, refresh_tokens, users};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, TransactionTrait};
use uuid::Uuid;

use super::{
    error::{ErrorCode, OAuthError, OAuthResult},
    mrrt, scope,
    token::{active_user, app_gone, ensure_assigned, inactive_user, load_app},
};
use crate::{
    app::AppState,
    audit, backchannel, notify,
    tenancy::Tenant,
    tokens::{
        self, Delegated, Refresh, TokenSet,
        refresh::{self, State},
    },
};

pub(super) fn invalid_scope(msg: &str) -> OAuthError {
    OAuthError::new(ErrorCode::InvalidScope, msg)
}

/// The requested OIDC scopes, which must be within the original grant.
fn narrow_oidc(
    original_oidc: &[String],
    requested: &scope::RequestedScopes,
) -> OAuthResult<Vec<String>> {
    if !requested.oidc.iter().all(|s| original_oidc.contains(s)) {
        return Err(invalid_scope("scope exceeds the original grant"));
    }
    Ok(requested.oidc.clone())
}

/// Narrows the grant's own resource values to `requested` (`.default` =
/// all of them); `None` when `requested` exceeds them.
fn narrow_values(original_values: &[String], requested: &[String]) -> Option<Vec<String>> {
    if requested.iter().any(|v| v == scope::DEFAULT) {
        return Some(original_values.to_vec());
    }
    if !requested.iter().all(|v| original_values.contains(v)) {
        return None;
    }
    Some(requested.to_vec())
}

pub async fn grant(
    state: &AppState,
    tenant: &Tenant,
    ip: Option<IpAddr>,
    client: &applications::Model,
    params: &HashMap<String, String>,
) -> OAuthResult<TokenSet> {
    let conn = &state.db;
    let presented = params
        .get("refresh_token")
        .ok_or_else(|| OAuthError::invalid_request("refresh_token is required"))?;
    let row = refresh::find(conn, tenant.id, presented)
        .await?
        .ok_or_else(|| OAuthError::invalid_grant("unknown refresh token"))?;
    if row.application_id != client.id {
        return Err(OAuthError::invalid_grant(
            "the refresh token was issued to another client",
        ));
    }
    let now = chrono::Utc::now().fixed_offset();
    match refresh::state(&row, now) {
        State::Active => {}
        State::Reused => return Err(reuse(state, tenant, conn, &row, client, ip).await?),
        State::Revoked => return Err(OAuthError::invalid_grant("refresh token revoked")),
        State::Expired => return Err(OAuthError::invalid_grant("refresh token expired")),
    }
    let user = active_user(conn, tenant.id, row.user_id).await?;
    let original_resource = load_app(conn, row.resource_application_id).await?;
    let (original_oidc, mut original_values) = scope::split_stored(&row.scopes);
    // Scopes the resource has since stopped exposing are never re-minted
    // (deleting a scope also revokes the families holding it; this keeps
    // the guarantee even for a family that slipped past that).
    if let Some(resource) = &original_resource {
        let exposed = scope::exposed_values(conn, resource.id).await?;
        original_values.retain(|v| exposed.contains(v));
    }

    // Rotation and issuance share ONE transaction: a concurrent redemption
    // of the same token blocks on its row lock until we commit, then sees it
    // rotated and revokes the family — including the token we just issued.
    // It opens before the scope checks so another resource's consent is read
    // under lock (`mrrt::resolve`); a request rejected before `mark_rotated`
    // rolls back and does not burn the token.
    let txn = conn.begin().await?;
    // The user first (global order user → application → consent / session
    // → tokens, see `backchannel::lock_user`): `mrrt::resolve` locks consent rows, which
    // deleting the user (holding it `FOR UPDATE`) cascades to.
    // `user` was read before the lock: a disable that committed meanwhile
    // shows only here.
    if !backchannel::lock_user(&txn, tenant.id, row.user_id)
        .await?
        .is_active()
    {
        return Err(inactive_user());
    }
    let requested = params
        .get("scope")
        .map(|raw| scope::parse(raw))
        .transpose()
        .map_err(|m| invalid_scope(&m))?;
    let found = match requested.as_ref().and_then(|r| r.resource.as_ref()) {
        Some((prefix, _)) => scope::find_resource(&txn, tenant.id, prefix).await?,
        None => None,
    };
    // Then the apps — client, the grant's resource and the requested one,
    // together in id order — before any consent or token row lock
    // (`backchannel::lock_apps`): deleting one cascades to them. Gone, the
    // presented token went with the first two.
    let apps: Vec<Uuid> = [
        Some(client.id),
        row.resource_application_id,
        found.as_ref().map(|f| f.id),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !backchannel::lock_apps(&txn, tenant.id, &apps).await? {
        return Err(app_gone());
    }
    let (oidc, resource, values) = match requested {
        None => (original_oidc, original_resource, original_values),
        Some(requested) => {
            let oidc = narrow_oidc(&original_oidc, &requested)?;
            match &requested.resource {
                None => (oidc, None, Vec::new()),
                Some((_, values)) => {
                    let narrowed = match (&found, &original_resource) {
                        (Some(found), Some(orig)) if found.id == orig.id => {
                            narrow_values(&original_values, values)
                        }
                        _ => None,
                    };
                    match narrowed {
                        Some(values) => (oidc, original_resource, values),
                        // Another resource than the grant's, or more of its
                        // own: Entra-style multi-resource refresh, on live
                        // consent and MFA.
                        None => {
                            let (res, values) =
                                mrrt::resolve(&txn, tenant, client, &row, found, values).await?;
                            (oidc, Some(res), values)
                        }
                    }
                }
            }
        }
    };
    // Re-checked on every refresh: assignments can be removed. Only the
    // resource actually minted for counts — a narrowed request drops the
    // grant's, a multi-resource refresh brings its own (`mrrt`).
    ensure_assigned(&txn, tenant, &user, client, resource.as_ref()).await?;
    // Lock order: user, session, then refresh tokens — the order admin
    // revocation (user `FOR UPDATE`, then `backchannel::queue`), logout and
    // session revocation (session, then `revoke_by_session`) take them. The
    // user is locked even when the session is gone: the new token's FK would
    // otherwise take it after the presented token's row lock. Taking the
    // token row first would deadlock against them.
    backchannel::record_client(&txn, tenant.id, row.user_id, row.session_id, client.id).await?;
    if !refresh::mark_rotated(&txn, row.id, row.family_id).await? {
        // Revoked meanwhile (e.g. the session just ended) is no replay: no
        // alarm, but still finish the family's revocation.
        let current = refresh_tokens::Entity::find_by_id(row.id)
            .one(&txn)
            .await
            .map_err(anyhow::Error::from)?;
        if current.is_some_and(|c| c.rotated_at.is_none()) {
            refresh::revoke_family(&txn, row.family_id).await?;
            txn.commit().await?;
            return Err(OAuthError::invalid_grant("refresh token revoked"));
        }
        let err = reuse(state, tenant, &txn, &row, client, ip).await?;
        txn.commit().await?;
        return Err(err);
    }

    let issuer = state.config.issuer(&tenant.slug);
    let set = tokens::issue_delegated(
        &txn,
        &state.config.master_key,
        Delegated {
            tenant,
            issuer: &issuer,
            client,
            user: &user,
            session_id: row.session_id,
            amr: &row.amr,
            auth_time: row.auth_time,
            nonce: None,
            oidc_scopes: &oidc,
            resource: resource.as_ref(),
            resource_scopes: &values,
            authorization_code_id: row.authorization_code_id,
            refresh: Some(Refresh {
                family_id: row.family_id,
                expires_at: row.expires_at,
                scopes: row.scopes.to_vec(),
                resource_app_id: row.resource_application_id,
            }),
        },
    )
    .await?;
    txn.commit().await?;
    Ok(set)
}

/// Revokes the family, audits the replay and warns the user (the token may
/// have been stolen).
async fn reuse(
    state: &AppState,
    tenant: &Tenant,
    conn: &impl sea_orm::ConnectionTrait,
    row: &refresh_tokens::Model,
    client: &applications::Model,
    ip: Option<IpAddr>,
) -> OAuthResult<OAuthError> {
    tracing::warn!(family_id = %row.family_id, "refresh token reuse; revoking the family");
    refresh::revoke_family(conn, row.family_id).await?;
    let details = serde_json::json!({ "family_id": row.family_id });
    audit::token_replay(
        conn,
        audit::EventType::TokenRefreshReuse,
        row.tenant_id,
        row.application_id,
        row.user_id,
        ip,
        details,
    )
    .await?;
    let user = users::Entity::find_by_id(row.user_id)
        .filter(users::Column::TenantId.eq(row.tenant_id))
        .one(conn)
        .await
        .map_err(anyhow::Error::from)?;
    if let Some(user) = user {
        let facts = [("Application", client.display_name.clone())];
        notify::event(
            conn,
            &state.config,
            tenant,
            &user,
            NotifyEvent::TokenReuse,
            &facts,
        )
        .await?;
    }
    Ok(OAuthError::invalid_grant(
        "refresh token already used; the grant was revoked",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn down_scoping_rules() {
        let oidc = s(&["openid", "offline_access"]);
        let values = s(&["read", "write"]);
        let req = scope::parse("openid api://x/read").unwrap();
        assert_eq!(narrow_oidc(&oidc, &req).unwrap(), s(&["openid"]));
        assert_eq!(narrow_values(&values, &s(&["read"])), Some(s(&["read"])));
        assert_eq!(
            narrow_values(&values, &s(&[scope::DEFAULT])),
            Some(values.clone())
        );
        let req = scope::parse("email").unwrap();
        assert!(narrow_oidc(&oidc, &req).is_err());
        assert_eq!(narrow_values(&values, &s(&["read", "delete"])), None);
    }
}
