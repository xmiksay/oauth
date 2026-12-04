//! Revocation of what a deleted scope granted ([`revoke_by_scope`],
//! re-exported as `refresh::revoke_by_scope`). Scope lists and the `scp`
//! claim are JSON, so tokens are matched here after a narrower query.

use anyhow::Context;
use entity::{StringList, opaque_access_tokens, refresh_tokens};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

use super::{opaque, refresh::revoke_family};

/// Opaque tokens revoked per statement by [`revoke_by_scope`].
const REVOKE_CHUNK: usize = 500;

/// A deleted scope: every family of `resource_app_id` whose grant holds
/// `value`, their opaque access tokens, and every other opaque access token
/// for the resource carrying `value` (minted through a multi-resource
/// refresh, so it belongs to a family of another resource).
pub async fn revoke_by_scope(
    conn: &impl ConnectionTrait,
    tenant_id: Uuid,
    resource_app_id: Uuid,
    value: &str,
) -> anyhow::Result<()> {
    // The scope lists are JSON: the resource's families are matched here.
    let tokens: Vec<(Uuid, StringList)> = refresh_tokens::Entity::find()
        .select_only()
        .column(refresh_tokens::Column::FamilyId)
        .column(refresh_tokens::Column::Scopes)
        .filter(refresh_tokens::Column::TenantId.eq(tenant_id))
        .filter(refresh_tokens::Column::ResourceApplicationId.eq(resource_app_id))
        .into_tuple()
        .all(conn)
        .await
        .context("loading the resource's refresh tokens")?;
    for family_id in families_holding(&tokens, value) {
        revoke_family(conn, family_id).await?;
    }
    // Likewise the claims: `scp` is the space-separated delegated scopes.
    use opaque_access_tokens::Column;
    let live: Vec<(Uuid, serde_json::Value)> = opaque_access_tokens::Entity::find()
        .select_only()
        .column(Column::Id)
        .column(Column::Claims)
        .filter(Column::TenantId.eq(tenant_id))
        .filter(Column::ResourceApplicationId.eq(resource_app_id))
        .filter(Column::RevokedAt.is_null())
        .into_tuple()
        .all(conn)
        .await
        .context("loading the resource's opaque tokens")?;
    let holding: Vec<Uuid> = live
        .iter()
        .filter(|(_, claims)| scp_holds(claims, value))
        .map(|(id, _)| *id)
        .collect();
    for chunk in holding.chunks(REVOKE_CHUNK) {
        opaque::revoke_where(conn, Column::Id.is_in(chunk.iter().copied()))
            .await
            .context("revoking opaque tokens of a deleted scope")?;
    }
    Ok(())
}

/// Whether the token claims' `scp` lists `value`.
fn scp_holds(claims: &serde_json::Value, value: &str) -> bool {
    claims
        .get("scp")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|scp| scp.split(' ').any(|s| s == value))
}
/// The distinct families (in first-seen order) of the tokens holding `value`.
fn families_holding(tokens: &[(Uuid, StringList)], value: &str) -> Vec<Uuid> {
    let mut out: Vec<Uuid> = Vec::new();
    for (family, scopes) in tokens {
        if scopes.iter().any(|s| s == value) && !out.contains(family) {
            out.push(*family);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scp_is_matched_token_by_token() {
        let claims = serde_json::json!({ "scp": "read write.all" });
        assert!(scp_holds(&claims, "read"));
        assert!(scp_holds(&claims, "write.all"));
        assert!(!scp_holds(&claims, "write"));
        assert!(!scp_holds(&serde_json::json!({}), "read"));
    }

    #[test]
    fn families_holding_matches_exact_values_once() {
        let (a, b, c) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let list = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<StringList>();
        let tokens = [
            (a, list(&["read", "write"])),
            (b, list(&["reader"])),
            (a, list(&["read"])),
            (c, list(&["openid", "read"])),
        ];
        assert_eq!(families_holding(&tokens, "read"), vec![a, c]);
        assert!(families_holding(&tokens, "admin").is_empty());
    }
}
