//! `applications` table.

use sea_orm::entity::prelude::*;

use crate::StringList;

use crate::enums::{
    AccessTokenFormat, AppMfaPolicy, ClientType, GroupsClaimFormat, IdTokenGroups, IdTokenRoles,
    SigningAlg,
};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "applications")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub tenant_id: Uuid,
    /// Unique per tenant; the OAuth `client_id`.
    pub client_id: String,
    pub display_name: String,
    pub client_type: ClientType,
    pub builtin: bool,
    pub redirect_uris: StringList,
    pub post_logout_redirect_uris: StringList,
    /// Explicitly allowed CORS origins (`scheme://host[:port]`).
    pub web_origins: StringList,
    /// Audience / resource URI (e.g. `api://management-api`); unique per tenant.
    pub identifier_uri: Option<String>,
    pub access_token_format: AccessTokenFormat,
    pub signing_alg: SigningAlg,
    /// What the `groups` claim carries: in access tokens for this (resource)
    /// app, and in its own ID tokens / userinfo responses (as client).
    pub groups_claim_format: GroupsClaimFormat,
    /// Which groups this (client) app's ID tokens and userinfo list.
    pub id_token_groups: IdTokenGroups,
    /// Whether this (client) app's ID tokens and userinfo list its roles.
    pub id_token_roles: IdTokenRoles,
    /// Only principals holding one of this app's roles (user: directly or
    /// via a group; app: an application permission) get tokens to / for it.
    pub assignment_required: bool,
    pub access_token_ttl_secs: i32,
    pub refresh_token_ttl_secs: i32,
    /// Opt-in to the device authorization grant (RFC 8628).
    pub device_code_enabled: bool,
    /// Authorization requests must carry a PKCE S256 challenge; only a
    /// confidential client may turn it off (DB CHECK).
    pub pkce_required: bool,
    /// Plain-http `localhost` redirect URIs allowed, with the loopback rules
    /// of `127.0.0.1` (RFC 8252 §7.3); only public clients (DB CHECK).
    pub allow_localhost_redirect: bool,
    /// `required` forces MFA for sign-ins to this app (as client or resource).
    pub mfa_policy: AppMfaPolicy,
    /// OIDC Back-Channel Logout 1.0: where logout tokens are POSTed.
    pub backchannel_logout_uri: Option<String>,
    /// The client wants `sid` in logout tokens (we always send it).
    pub backchannel_logout_session_required: bool,
    /// Created or adopted by `oauth apply`, which may delete it.
    pub managed: bool,
    pub created_at: DateTimeWithTimeZone,
    pub updated_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {
    /// Keeps the CORS origin index in step with every app an `ActiveModel`
    /// writes, on the same connection (`crate::origins`).
    async fn after_save<C>(model: Model, db: &C, _insert: bool) -> Result<Model, DbErr>
    where
        C: ConnectionTrait,
    {
        crate::origins::sync(db, &model).await?;
        Ok(model)
    }
}
