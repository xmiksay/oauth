//! Append-only audit log (`audit_events`). Mutations record their event on
//! the connection / transaction that performs them, so an event exists iff
//! the change committed. Details never carry secrets, passwords or tokens —
//! only ids, names and changed field names.

use std::{collections::BTreeMap, net::IpAddr};

use anyhow::Context;
use entity::{
    audit_events,
    enums::{ActorType, Outcome},
    tenants,
};
use sea_orm::{
    ActiveValue::Set, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect,
};
use serde_json::Value;
use uuid::Uuid;

macro_rules! event_types {
    ($($variant:ident => $name:literal,)+) => {
        /// Closed set of audited event types (wire / DB names via [`Self::as_str`]).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum EventType { $($variant,)+ }

        impl EventType {
            pub const ALL: &[Self] = &[$(Self::$variant,)+];

            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $name,)+ }
            }
        }
    };
}

event_types! {
    SignIn => "sign_in",
    TokenRefreshReuse => "token.refresh_reuse",
    TokenCodeReplay => "token.code_replay",
    ClientAuthLockout => "client_auth.lockout",
    DeviceCodeApprove => "device_code.approve",
    DeviceCodeDeny => "device_code.deny",
    DeviceCodeRedeem => "device_code.redeem",
    TenantCreate => "tenant.create",
    TenantUpdate => "tenant.update",
    TenantRename => "tenant.rename",
    UserCreate => "user.create",
    UserUpdate => "user.update",
    UserDelete => "user.delete",
    UserPasswordReset => "user.password_reset",
    UserPasswordChange => "user.password_change",
    UserMfaReset => "user.mfa_reset",
    UserSessionsRevoke => "user.sessions_revoke",
    UserSessionRevoke => "user.session_revoke",
    UserProfileUpdate => "user.profile_update",
    MfaTotpEnroll => "user.mfa.totp_enroll",
    MfaTotpRemove => "user.mfa.totp_remove",
    MfaRecoveryCodesRegenerate => "user.mfa.recovery_codes_regenerate",
    MfaPasskeyRegister => "user.mfa.passkey_register",
    MfaPasskeyRename => "user.mfa.passkey_rename",
    MfaPasskeyRemove => "user.mfa.passkey_remove",
    PasskeySignCountRegression => "user.mfa.passkey_sign_count_regression",
    TelegramLink => "user.mfa.telegram_link",
    TelegramUnlink => "user.mfa.telegram_unlink",
    EmailVerifyRequest => "user.email_verify_request",
    EmailVerify => "user.email_verify",
    PasswordResetRequest => "user.password_reset_request",
    PasswordResetComplete => "user.password_reset_complete",
    UserInvite => "user.invite",
    UserInviteAccept => "user.invite_accept",
    EmailChangeRequest => "user.email_change_request",
    EmailChangeComplete => "user.email_change_complete",
    NotificationPrefsUpdate => "user.notification_prefs_update",
    UserIdentityLink => "user.identity_link",
    UserIdentityUnlink => "user.identity_unlink",
    GroupCreate => "group.create",
    GroupUpdate => "group.update",
    GroupDelete => "group.delete",
    GroupMemberAdd => "group.member_add",
    GroupMemberRemove => "group.member_remove",
    GroupMemberGroupAdd => "group.member_group_add",
    GroupMemberGroupRemove => "group.member_group_remove",
    DirectoryRoleAssign => "directory_role.assign",
    DirectoryRoleUnassign => "directory_role.unassign",
    ApplicationCreate => "application.create",
    ApplicationUpdate => "application.update",
    ApplicationDelete => "application.delete",
    ApplicationSecretAdd => "application.secret_add",
    ApplicationSecretRemove => "application.secret_remove",
    ApplicationScopeAdd => "application.scope_add",
    ApplicationScopeUpdate => "application.scope_update",
    ApplicationScopeRemove => "application.scope_remove",
    ApplicationRoleAdd => "application.role_add",
    ApplicationRoleUpdate => "application.role_update",
    ApplicationRoleRemove => "application.role_remove",
    ApplicationPermissionAdd => "application.permission_add",
    ApplicationPermissionRemove => "application.permission_remove",
    RoleAssignmentCreate => "app_role_assignment.create",
    RoleAssignmentDelete => "app_role_assignment.delete",
    ConsentGrant => "consent.grant",
    ConsentRevoke => "consent.revoke",
    IdentityProviderCreate => "identity_provider.create",
    IdentityProviderUpdate => "identity_provider.update",
    IdentityProviderDelete => "identity_provider.delete",
    IdpGroupMappingAdd => "identity_provider.group_mapping_add",
    IdpGroupMappingRemove => "identity_provider.group_mapping_remove",
}

/// The object an event is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Tenant(Uuid),
    User(Uuid),
    Group(Uuid),
    Application(Uuid),
    DirectoryRoleAssignment(Uuid),
    AppRoleAssignment(Uuid),
    ConsentGrant(Uuid),
    IdentityProvider(Uuid),
}

impl Target {
    fn parts(self) -> (&'static str, Uuid) {
        match self {
            Self::Tenant(id) => ("tenant", id),
            Self::User(id) => ("user", id),
            Self::Group(id) => ("group", id),
            Self::Application(id) => ("application", id),
            Self::DirectoryRoleAssignment(id) => ("directory_role_assignment", id),
            Self::AppRoleAssignment(id) => ("app_role_assignment", id),
            Self::ConsentGrant(id) => ("consent_grant", id),
            Self::IdentityProvider(id) => ("identity_provider", id),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    /// `None`: anonymous — a sign-in attempt for an account that doesn't
    /// exist, a password-reset request or a client-authentication lockout
    /// (whoever sent it).
    User(Option<Uuid>),
    Application(Uuid),
    System,
    /// `oauth apply` (declarative provisioning, direct database access).
    Apply,
}

pub struct Event {
    pub tenant_id: Uuid,
    pub actor: Actor,
    pub event_type: EventType,
    pub target: Option<Target>,
    pub outcome: Outcome,
    pub ip: Option<IpAddr>,
    /// A JSON object; `Value::Null` stores `{}`.
    pub details: Value,
}

pub async fn record(conn: &impl ConnectionTrait, event: Event) -> anyhow::Result<()> {
    let (actor_type, actor_id) = match event.actor {
        Actor::User(id) => (ActorType::User, id),
        Actor::Application(id) => (ActorType::Application, Some(id)),
        Actor::System => (ActorType::System, None),
        Actor::Apply => (ActorType::Apply, None),
    };
    let target = event.target.map(Target::parts);
    let details = match event.details {
        Value::Null => Value::Object(serde_json::Map::new()),
        other => other,
    };
    let row = audit_events::ActiveModel {
        id: Set(Uuid::now_v7()),
        tenant_id: Set(event.tenant_id),
        at: Set(chrono::Utc::now().fixed_offset()),
        actor_type: Set(actor_type),
        actor_id: Set(actor_id),
        event_type: Set(event.event_type.as_str().to_owned()),
        target_type: Set(target.map(|(kind, _)| kind.to_owned())),
        target_id: Set(target.map(|(_, id)| id)),
        outcome: Set(event.outcome),
        ip: Set(event.ip.map(|ip| ip.to_string())),
        details: Set(details),
    };
    audit_events::Entity::insert(row)
        .exec_without_returning(conn)
        .await
        .context("writing audit event")?;
    Ok(())
}

/// A replayed refresh token or authorization code: presented by the client
/// (actor) on behalf of the user (target); always a failure.
pub async fn token_replay(
    conn: &impl ConnectionTrait,
    event_type: EventType,
    tenant_id: Uuid,
    client_app_id: Uuid,
    user_id: Uuid,
    ip: Option<IpAddr>,
    details: Value,
) -> anyhow::Result<()> {
    record(
        conn,
        Event {
            tenant_id,
            actor: Actor::Application(client_app_id),
            event_type,
            target: Some(Target::User(user_id)),
            outcome: Outcome::Failure,
            ip,
            details,
        },
    )
    .await
}

/// Deletes events older than their tenant's `audit_retention_days`: one
/// DELETE per distinct retention, the cutoff computed here (date arithmetic
/// on a column has no portable SQL form).
pub async fn sweep(conn: &impl ConnectionTrait) -> anyhow::Result<u64> {
    let tenants: Vec<(Uuid, i32)> = tenants::Entity::find()
        .select_only()
        .column(tenants::Column::Id)
        .column(tenants::Column::AuditRetentionDays)
        .into_tuple()
        .all(conn)
        .await
        .context("loading audit retention")?;
    let now = chrono::Utc::now().fixed_offset();
    let mut deleted = 0;
    for (days, ids) in by_retention(tenants) {
        let result = audit_events::Entity::delete_many()
            .filter(audit_events::Column::TenantId.is_in(ids))
            .filter(audit_events::Column::At.lt(now - chrono::Duration::days(i64::from(days))))
            .exec(conn)
            .await
            .context("sweeping audit events")?;
        deleted += result.rows_affected;
    }
    Ok(deleted)
}

/// Tenant ids grouped by their retention in days.
fn by_retention(tenants: Vec<(Uuid, i32)>) -> BTreeMap<i32, Vec<Uuid>> {
    let mut out: BTreeMap<i32, Vec<Uuid>> = BTreeMap::new();
    for (id, days) in tenants {
        out.entry(days).or_default().push(id);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenants_are_swept_per_retention() {
        let (a, b, c) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let groups = by_retention(vec![(a, 30), (b, 90), (c, 30)]);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[&30], [a, c]);
        assert_eq!(groups[&90], [b]);
    }

    /// The shape of `audit_events.event_type` (lowercase dotted names).
    fn shape_ok(name: &str) -> bool {
        name.split('.').all(|part| {
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        })
    }

    #[test]
    fn event_type_names_are_unique_and_match_the_db_check() {
        let mut seen = std::collections::HashSet::new();
        for event in EventType::ALL {
            let name = event.as_str();
            assert!(shape_ok(name), "{name}");
            assert!(seen.insert(name), "duplicate {name}");
        }
    }

    #[test]
    fn target_types_match_the_db_check() {
        let id = Uuid::nil();
        for target in [
            Target::Tenant(id),
            Target::User(id),
            Target::Group(id),
            Target::Application(id),
            Target::DirectoryRoleAssignment(id),
            Target::AppRoleAssignment(id),
            Target::ConsentGrant(id),
            Target::IdentityProvider(id),
        ] {
            let (kind, _) = target.parts();
            assert!(
                kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{kind}"
            );
        }
    }
}
