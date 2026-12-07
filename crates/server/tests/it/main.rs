//! All integration tests, as modules of ONE test binary: one link instead
//! of one per file, and cargo runs every test in parallel rather than one
//! binary after another. Add a new test file as a module here.

// Test-only crate: helpers outside `#[test]` fns (e.g. in `common`) panic on
// setup failure by design, which clippy's in-tests allowances don't cover.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

mod apex_adoption;
mod apex_tenant;
mod apex_tenant_origins;
mod app_invariants;
mod application_origins;
mod assignment_device;
mod assignment_flows;
mod assignment_required;
mod authn;
mod backchannel_code;
mod backchannel_logout;
mod backchannel_races;
mod backchannel_sessions;
mod bootstrap;
mod bootstrap_json;
mod bootstrap_provisioning;
mod bootstrap_provisioning_guard;
mod client_auth_rate_limit;
mod custom_domains;
mod custom_domains_api;
mod custom_host_public_url;
mod device_code;
mod device_code_revocation;
mod device_code_security;
mod directory;
mod disable_races;
mod email_hardening;
mod email_links;
mod email_outbox;
mod email_reset;
mod federation_account;
mod federation_admin;
mod federation_completion;
mod federation_groups;
mod federation_groups_scope;
mod federation_groups_tenants;
mod federation_hardening;
mod federation_link_stage;
mod federation_login;
mod federation_presets;
mod federation_repoint;
mod federation_security;
mod group_names;
mod group_nesting_api;
mod group_nesting_apply;
mod group_nesting_claims;
mod group_nesting_federation;
mod group_nesting_races;
mod groups_scope;
mod health;
mod id_token_groups;
mod id_token_roles;
mod jobs;
mod localhost_redirect;
mod localhost_redirect_apply;
mod management_app_children;
mod management_app_rules;
mod management_apps;
mod management_audit;
mod management_directory;
mod management_email_verified;
mod management_me;
mod management_patch_changes;
mod management_patch_children;
mod management_rbac;
mod management_rbac_matrix;
mod management_secret_idempotent;
mod management_secret_options;
mod management_tenant_users;
mod management_tenant_users_body;
mod management_tenants;
mod metrics;
mod mfa_policy;
mod mfa_policy_admin;
mod mfa_policy_factors;
mod migrate;
mod mysql_backend;
mod named_locks;
mod normalized_keys;
mod oidc_code_flow;
mod oidc_cors;
mod oidc_cors_management;
mod oidc_hygiene;
mod oidc_logout;
mod oidc_mrrt;
mod oidc_mrrt_policy;
mod oidc_races;
mod oidc_security;
mod oidc_session;
mod oidc_tokens;
mod outbox_lease;
mod outbox_takeover;
mod passkeys_account;
mod passkeys_admin;
mod passkeys_challenges;
mod passkeys_invite;
mod passkeys_login;
mod passkeys_reauth;
mod pkce_optional;
mod provision_api_view;
mod provision_apply;
mod provision_effects;
mod provision_errors;
mod provision_grant_races;
mod provision_logout_idps;
mod provision_races;
mod provision_ref_races;
mod provision_secrets;
mod provision_token_races;
mod realm_isolation;
mod realm_tenants;
mod realm_tenants_api;
mod retired_tenant_slugs;
mod schema_constraints;
mod schema_upgrade;
mod scope_removal_races;
mod secret_expiry_warnings;
mod serve;
mod single_use;
mod spa;
mod sqlite_backend;
mod system_tenant_slug;
mod telegram_codes;
mod telegram_link;
mod telegram_login;
mod telegram_notify;
mod tenancy;
mod tenants;
