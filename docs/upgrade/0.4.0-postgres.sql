-- Converts an oauth 0.3.0 Postgres database to the 0.4.0 schema
-- (`m20261205_000001_baseline`), schema and data, in ONE transaction.
--
-- Operator script, not a migration: run it once, by hand, with every 0.3.0
-- replica stopped and after a backup — the procedure is in docs/deploy.md
-- ("Upgrading to 0.4.0"):
--
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f docs/upgrade/0.4.0-postgres.sql
--
-- It refuses to run on anything but an unconverted 0.3.0 database (exactly
-- 0.3.0's 27 rows in `seaql_migrations`), so running it twice is harmless.
-- On any error nothing is changed.
--
-- What changes (the reasons are in crates/migration/src/lib.rs):
-- - text[] columns become jsonb arrays (values and order kept); their
--   '{}' defaults go (writers always set them).
-- - Enumerations and keyed / indexed text columns become varchar(n).
-- - Regex / array-size / byte-length CHECKs go (the application enforces
--   them); the others, lengths included, are re-created in portable form.
-- - lower() unique indexes become stored keys (`users.email_key`,
--   `groups.display_name_key`) with plain UNIQUE constraints.
-- - Partial unique indexes become "slot" columns under UNIQUE constraints
--   (`tenants.system_slot`, `signing_keys.slot`, `consent_grants.admin_grant`);
--   UNIQUE NULLS NOT DISTINCT becomes one UNIQUE per principal column;
--   other partial indexes become plain ones.
-- - `ON DELETE SET NULL (col)` FKs: `group_members.idp_id` keeps its FK
--   without an action, `device_authorizations.approved_session_id` becomes
--   a plain column.
-- - The retired_tenant_slugs trigger and its function go: a composite FK
--   to the system tenant's (id, system_slot) keeps its rows system-only.
-- - now() defaults become CURRENT_TIMESTAMP.
-- - seaql_migrations then records only the baseline; the server applies
--   the migrations after it at its next start, as on any 0.4.0 database.

BEGIN;

-- The lock 0.3.0's `oauth serve` / `bootstrap` take to migrate: a 0.3.0
-- replica started by mistake waits instead of interleaving. (0.4.0 takes a
-- row of its `locks` table instead; a 0.4.0 replica started meanwhile reads
-- the 0.3.0 `seaql_migrations` rows and refuses to start until this commits.)
SELECT pg_advisory_xact_lock(8025825153779591527);

DO $$
DECLARE
    expected text[] := ARRAY[
        'm20261013_000001_directory', 'm20261013_000002_applications',
        'm20261013_000003_signing_keys', 'm20261013_000004_oidc',
        'm20261013_000005_audit', 'm20261014_000006_email',
        'm20261014_000007_webauthn', 'm20261014_000008_telegram',
        'm20261018_000009_federation', 'm20261121_000010_web_origins',
        'm20261121_000011_group_names', 'm20261121_000012_device_code',
        'm20261122_000013_mfa_policy', 'm20261122_000014_idp_group_mappings',
        'm20261122_000015_idp_presets', 'm20261122_000016_assignment_required',
        'm20261122_000017_backchannel_logout', 'm20261122_000018_id_token_groups',
        'm20261122_000019_device_approved_session', 'm20261122_000020_secret_options',
        'm20261122_000021_retired_tenant_slugs', 'm20261122_000022_provisioning',
        'm20261203_000023_id_token_roles', 'm20261204_000024_managed_client_secrets',
        'm20261204_000025_pkce_required', 'm20261204_000026_localhost_redirect',
        'm20261204_000027_group_nesting'];
    found text[];
    ctype text;
BEGIN
    IF to_regclass('seaql_migrations') IS NULL THEN
        RAISE EXCEPTION 'no seaql_migrations table: this is not an oauth database';
    END IF;
    SELECT coalesce(array_agg(version ORDER BY version), '{}') INTO found FROM seaql_migrations;
    -- Later migrations may have run on top of the baseline.
    IF 'm20261205_000001_baseline' = ANY(found) THEN
        RAISE EXCEPTION 'already converted to the 0.4.0 baseline: nothing to do';
    END IF;
    IF found IS DISTINCT FROM expected THEN
        RAISE EXCEPTION 'not an oauth 0.3.0 database (seaql_migrations: %); upgrade it to 0.3.0 first', found;
    END IF;

    -- The new keys are filled with lower() here and by the server with the
    -- Unicode simple lowercase mapping (`entity::fold::key`) from now on:
    -- the same on a UTF-8 libc (not Turkic) or builtin C.UTF-8 locale. A
    -- full-mapping locale (ICU, PG_UNICODE_FAST) differs on İ and a final Σ;
    -- any other folds only ASCII. Refuse where the keys could differ.
    SELECT CASE datlocprovider
               WHEN 'c' THEN datctype
               ELSE datlocprovider::text || ':' || coalesce(datlocale, '')
           END
      INTO ctype
      FROM pg_database WHERE datname = current_database();
    IF ctype ~* '^b:C\.UTF-?8$'
       OR (ctype !~ '^[bi]:' AND ctype ~* 'utf-?8' AND ctype !~* '^(tr|az)_') THEN
        NULL;
    ELSIF ctype ~* '^b:PG_UNICODE_FAST$' OR (ctype ~* '^i:' AND ctype !~* '^i:(tr|az)') THEN
        IF EXISTS (SELECT 1 FROM users WHERE email ~ '[İΣ]')
           OR EXISTS (SELECT 1 FROM groups WHERE display_name ~ '[İΣ]') THEN
            RAISE EXCEPTION 'a user email or group name contains İ or Σ, which the database locale (%) lowercases differently from the server; rename it first', ctype;
        END IF;
    ELSIF EXISTS (SELECT 1 FROM users WHERE email ~ '[^\x01-\x7f]')
          OR EXISTS (SELECT 1 FROM groups WHERE display_name ~ '[^\x01-\x7f]') THEN
        RAISE EXCEPTION 'the database locale (%) does not case-fold non-ASCII names like the server; see docs/deploy.md', ctype;
    END IF;
END
$$;

-- 1. The retired_tenant_slugs guard trigger (now an application guard).
DROP TRIGGER retired_tenant_slugs_guard ON retired_tenant_slugs;
DROP TRIGGER retired_tenant_slugs_no_truncate ON retired_tenant_slugs;
DROP FUNCTION retired_tenant_slugs_guard();

-- 2. Every CHECK; the portable ones come back in step 7.
DO $$
DECLARE
    c record;
BEGIN
    FOR c IN
        SELECT conrelid::regclass AS tbl, conname FROM pg_constraint
        WHERE contype = 'c' AND connamespace = 'public'::regnamespace
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', c.tbl, c.conname);
    END LOOP;
END
$$;

-- 3. Postgres-only keys, indexes and FK actions.
ALTER TABLE app_required_permissions
    DROP CONSTRAINT app_required_permissions_application_id_scope_id_app_role_i_key;
ALTER TABLE app_role_assignments
    DROP CONSTRAINT app_role_assignments_app_role_id_user_id_group_id_client_ap_key;
ALTER TABLE consent_grants
    DROP CONSTRAINT consent_grants_client_application_id_resource_application_i_key;
ALTER TABLE device_authorizations DROP CONSTRAINT device_authorizations_approved_session_fkey;
ALTER TABLE retired_tenant_slugs DROP CONSTRAINT retired_tenant_slugs_tenant_id_fkey;
ALTER TABLE group_members DROP CONSTRAINT group_members_idp_fk;
DROP INDEX tenants_single_system;
DROP INDEX users_tenant_email;
DROP INDEX users_tenant_webauthn_handle;
DROP INDEX groups_tenant_id_lower_display_name_key;
DROP INDEX signing_keys_one_active;
DROP INDEX signing_keys_one_next;
DROP INDEX device_authorizations_approved_session;
DROP INDEX app_role_assignments_client;
DROP INDEX app_role_assignments_group;
DROP INDEX app_role_assignments_user;
DROP INDEX audit_events_actor;
DROP INDEX audit_events_target;
DROP INDEX client_secrets_expiry_pending_idx;
DROP INDEX consent_grants_user;
DROP INDEX device_authorizations_resource;
DROP INDEX device_authorizations_user;
DROP INDEX group_members_idp;
DROP INDEX opaque_access_tokens_code;
DROP INDEX opaque_access_tokens_family;
DROP INDEX outbox_due;
DROP INDEX refresh_tokens_code;

-- 4. Column types and defaults.
-- text[] → jsonb array, values in order.
ALTER TABLE applications
    ALTER COLUMN redirect_uris DROP DEFAULT,
    ALTER COLUMN redirect_uris TYPE jsonb USING to_jsonb(redirect_uris),
    ALTER COLUMN post_logout_redirect_uris DROP DEFAULT,
    ALTER COLUMN post_logout_redirect_uris TYPE jsonb USING to_jsonb(post_logout_redirect_uris),
    ALTER COLUMN web_origins DROP DEFAULT,
    ALTER COLUMN web_origins TYPE jsonb USING to_jsonb(web_origins);
ALTER TABLE app_roles
    ALTER COLUMN allowed_member_types TYPE jsonb USING to_jsonb(allowed_member_types);
ALTER TABLE consent_grants ALTER COLUMN scopes TYPE jsonb USING to_jsonb(scopes);
ALTER TABLE sessions ALTER COLUMN amr TYPE jsonb USING to_jsonb(amr);
ALTER TABLE login_transactions
    ALTER COLUMN amr DROP DEFAULT,
    ALTER COLUMN amr TYPE jsonb USING to_jsonb(amr);
ALTER TABLE authorization_codes
    ALTER COLUMN scopes TYPE jsonb USING to_jsonb(scopes),
    ALTER COLUMN amr TYPE jsonb USING to_jsonb(amr);
ALTER TABLE refresh_tokens
    ALTER COLUMN scopes TYPE jsonb USING to_jsonb(scopes),
    ALTER COLUMN amr TYPE jsonb USING to_jsonb(amr);
ALTER TABLE device_authorizations
    ALTER COLUMN scopes TYPE jsonb USING to_jsonb(scopes),
    ALTER COLUMN amr DROP DEFAULT,
    ALTER COLUMN amr TYPE jsonb USING to_jsonb(amr);
ALTER TABLE identity_providers
    ALTER COLUMN scopes DROP DEFAULT,
    ALTER COLUMN scopes TYPE jsonb USING to_jsonb(scopes),
    ALTER COLUMN email_domains DROP DEFAULT,
    ALTER COLUMN email_domains TYPE jsonb USING to_jsonb(email_domains),
    ALTER COLUMN allowed_tenants DROP DEFAULT,
    ALTER COLUMN allowed_tenants TYPE jsonb USING to_jsonb(allowed_tenants);
ALTER TABLE webauthn_credentials
    ALTER COLUMN transports DROP DEFAULT,
    ALTER COLUMN transports TYPE jsonb USING to_jsonb(transports);
-- No literal defaults on TEXT / JSON columns (MySQL refuses them).
ALTER TABLE audit_events ALTER COLUMN details DROP DEFAULT;
ALTER TABLE app_scopes ALTER COLUMN description DROP DEFAULT;
ALTER TABLE app_roles ALTER COLUMN description DROP DEFAULT;
-- Keyed / indexed text and enumerations: bounded strings (MySQL can't index
-- TEXT). Every value already fits: the application validates them.
ALTER TABLE tenants
    ALTER COLUMN slug TYPE varchar(63),
    ALTER COLUMN mfa_policy TYPE varchar(16),
    ALTER COLUMN mfa_policy SET DEFAULT 'optional';
ALTER TABLE users
    ALTER COLUMN user_type TYPE varchar(16),
    ALTER COLUMN user_type SET DEFAULT 'member';
ALTER TABLE directory_role_assignments ALTER COLUMN role TYPE varchar(32);
ALTER TABLE applications
    ALTER COLUMN client_id TYPE varchar(128),
    ALTER COLUMN client_type TYPE varchar(16),
    ALTER COLUMN identifier_uri TYPE varchar(256),
    ALTER COLUMN access_token_format TYPE varchar(16),
    ALTER COLUMN access_token_format SET DEFAULT 'jwt',
    ALTER COLUMN signing_alg TYPE varchar(8),
    ALTER COLUMN signing_alg SET DEFAULT 'RS256',
    ALTER COLUMN groups_claim_format TYPE varchar(8),
    ALTER COLUMN groups_claim_format SET DEFAULT 'id',
    ALTER COLUMN mfa_policy TYPE varchar(16),
    ALTER COLUMN mfa_policy SET DEFAULT 'inherit',
    ALTER COLUMN id_token_groups TYPE varchar(16),
    ALTER COLUMN id_token_groups SET DEFAULT 'none',
    ALTER COLUMN id_token_roles TYPE varchar(16),
    ALTER COLUMN id_token_roles SET DEFAULT 'none';
ALTER TABLE app_scopes ALTER COLUMN value TYPE varchar(120);
ALTER TABLE app_roles ALTER COLUMN value TYPE varchar(120);
ALTER TABLE signing_keys
    ALTER COLUMN kid TYPE varchar(64),
    ALTER COLUMN alg TYPE varchar(8),
    ALTER COLUMN status TYPE varchar(8);
ALTER TABLE login_transactions ALTER COLUMN stage TYPE varchar(16);
ALTER TABLE audit_events
    ALTER COLUMN actor_type TYPE varchar(16),
    ALTER COLUMN outcome TYPE varchar(8);
ALTER TABLE outbox ALTER COLUMN channel TYPE varchar(16);
ALTER TABLE email_tokens ALTER COLUMN purpose TYPE varchar(16);
ALTER TABLE notification_prefs ALTER COLUMN event TYPE varchar(32);
ALTER TABLE webauthn_challenges ALTER COLUMN purpose TYPE varchar(16);
ALTER TABLE identity_providers
    ALTER COLUMN name TYPE varchar(64),
    ALTER COLUMN kind TYPE varchar(16),
    ALTER COLUMN kind SET DEFAULT 'oidc',
    ALTER COLUMN client_auth TYPE varchar(8),
    ALTER COLUMN client_auth SET DEFAULT 'post',
    ALTER COLUMN policy TYPE varchar(16),
    ALTER COLUMN policy SET DEFAULT 'link_only';
ALTER TABLE user_identities ALTER COLUMN subject TYPE varchar(255);
ALTER TABLE federation_states ALTER COLUMN purpose TYPE varchar(8);
ALTER TABLE idp_group_mappings
    ALTER COLUMN claim TYPE varchar(64),
    ALTER COLUMN value TYPE varchar(256);
ALTER TABLE device_authorizations
    ALTER COLUMN status TYPE varchar(16),
    ALTER COLUMN status SET DEFAULT 'pending';
ALTER TABLE retired_tenant_slugs ALTER COLUMN slug TYPE varchar(63);

-- now() → CURRENT_TIMESTAMP, every timestamp default.
DO $$
DECLARE
    c record;
BEGIN
    FOR c IN
        SELECT table_name, column_name FROM information_schema.columns
        WHERE table_schema = 'public' AND column_default = 'now()'
    LOOP
        EXECUTE format('ALTER TABLE %I ALTER COLUMN %I SET DEFAULT CURRENT_TIMESTAMP',
                       c.table_name, c.column_name);
    END LOOP;
END
$$;

-- 5. New columns, filled from the rows.
ALTER TABLE tenants ADD COLUMN system_slot boolean;
UPDATE tenants SET system_slot = true WHERE is_system;

-- Every row is the system tenant's (the dropped trigger saw to it).
ALTER TABLE retired_tenant_slugs ADD COLUMN system_slot boolean;
UPDATE retired_tenant_slugs SET system_slot = true;
ALTER TABLE retired_tenant_slugs ALTER COLUMN system_slot SET NOT NULL;

ALTER TABLE users ADD COLUMN email_key varchar(512);
UPDATE users SET email_key = lower(email);
ALTER TABLE users ALTER COLUMN email_key SET NOT NULL;

ALTER TABLE groups ADD COLUMN display_name_key varchar(512);
UPDATE groups SET display_name_key = lower(display_name);
ALTER TABLE groups ALTER COLUMN display_name_key SET NOT NULL;

ALTER TABLE consent_grants ADD COLUMN admin_grant boolean;
UPDATE consent_grants SET admin_grant = true WHERE user_id IS NULL;

ALTER TABLE signing_keys ADD COLUMN slot varchar(8);
UPDATE signing_keys SET slot = status WHERE status <> 'retired';

-- 6. Portable keys, indexes and FKs.
ALTER TABLE tenants
    ADD CONSTRAINT tenants_single_system UNIQUE (system_slot),
    ADD CONSTRAINT tenants_id_system_slot_key UNIQUE (id, system_slot);
-- Only the system tenant's rows: it alone has system_slot = TRUE.
ALTER TABLE retired_tenant_slugs ADD CONSTRAINT retired_tenant_slugs_tenant_id_fkey
    FOREIGN KEY (tenant_id, system_slot) REFERENCES tenants (id, system_slot);
ALTER TABLE users ADD CONSTRAINT users_tenant_email UNIQUE (tenant_id, email_key);
ALTER TABLE users
    ADD CONSTRAINT users_tenant_webauthn_handle UNIQUE (tenant_id, webauthn_handle);
ALTER TABLE groups
    ADD CONSTRAINT groups_tenant_display_name_key UNIQUE (tenant_id, display_name_key);
ALTER TABLE group_members ADD CONSTRAINT group_members_idp_fk
    FOREIGN KEY (tenant_id, idp_id) REFERENCES identity_providers (tenant_id, id);
ALTER TABLE app_required_permissions
    ADD CONSTRAINT app_required_permissions_scope_key UNIQUE (application_id, scope_id),
    ADD CONSTRAINT app_required_permissions_role_key UNIQUE (application_id, app_role_id);
ALTER TABLE app_role_assignments
    ADD CONSTRAINT app_role_assignments_user_key UNIQUE (app_role_id, user_id),
    ADD CONSTRAINT app_role_assignments_group_key UNIQUE (app_role_id, group_id),
    ADD CONSTRAINT app_role_assignments_client_key UNIQUE (app_role_id, client_application_id);
ALTER TABLE consent_grants
    ADD CONSTRAINT consent_grants_user_key
        UNIQUE (client_application_id, resource_application_id, user_id),
    ADD CONSTRAINT consent_grants_admin_key
        UNIQUE (client_application_id, resource_application_id, admin_grant);
ALTER TABLE signing_keys
    ADD CONSTRAINT signing_keys_one_per_slot UNIQUE (tenant_id, alg, slot);

CREATE INDEX app_role_assignments_client ON app_role_assignments (tenant_id, client_application_id);
CREATE INDEX app_role_assignments_group ON app_role_assignments (tenant_id, group_id);
CREATE INDEX app_role_assignments_user ON app_role_assignments (tenant_id, user_id);
CREATE INDEX audit_events_actor ON audit_events (tenant_id, actor_id, id DESC);
CREATE INDEX audit_events_target ON audit_events (tenant_id, target_id, id DESC);
CREATE INDEX client_secrets_expiry_pending_idx ON client_secrets (expires_at);
CREATE INDEX consent_grants_user ON consent_grants (tenant_id, user_id);
CREATE INDEX device_authorizations_resource
    ON device_authorizations (tenant_id, resource_application_id);
CREATE INDEX device_authorizations_user ON device_authorizations (tenant_id, user_id);
CREATE INDEX group_members_idp ON group_members (tenant_id, idp_id, user_id);
CREATE INDEX opaque_access_tokens_code ON opaque_access_tokens (authorization_code_id);
CREATE INDEX opaque_access_tokens_family ON opaque_access_tokens (family_id);
CREATE INDEX outbox_due ON outbox (channel, next_attempt_at);
CREATE INDEX refresh_tokens_code ON refresh_tokens (authorization_code_id);

-- 7. The portable CHECKs (as the baseline creates them).
ALTER TABLE tenants
    ADD CONSTRAINT tenants_audit_retention_days_check CHECK (audit_retention_days > 0),
    ADD CONSTRAINT tenants_mfa_policy_check CHECK (mfa_policy IN ('optional', 'required')),
    ADD CONSTRAINT tenants_system_slot_check CHECK (
        (is_system AND system_slot IS NOT NULL AND system_slot = TRUE)
        OR (NOT is_system AND system_slot IS NULL));
ALTER TABLE users
    ADD CONSTRAINT users_user_type_check CHECK (user_type IN ('member', 'guest'));
ALTER TABLE group_members
    ADD CONSTRAINT group_members_source_check CHECK (manual OR idp_id IS NOT NULL);
ALTER TABLE group_nestings
    ADD CONSTRAINT group_nestings_not_self CHECK (group_id <> member_group_id);
ALTER TABLE directory_role_assignments
    ADD CONSTRAINT directory_role_assignments_role_check
        CHECK (role IN ('GlobalAdmin', 'ApplicationAdmin', 'UserAdmin'));
ALTER TABLE applications
    ADD CONSTRAINT applications_access_token_format_check
        CHECK (access_token_format IN ('jwt', 'opaque')),
    ADD CONSTRAINT applications_access_token_ttl_secs_check
        CHECK (access_token_ttl_secs BETWEEN 300 AND 86400),
    ADD CONSTRAINT applications_allow_localhost_redirect_check
        CHECK (NOT allow_localhost_redirect OR client_type = 'public'),
    ADD CONSTRAINT applications_client_type_check
        CHECK (client_type IN ('confidential', 'public')),
    ADD CONSTRAINT applications_groups_claim_format_check
        CHECK (groups_claim_format IN ('id', 'name')),
    ADD CONSTRAINT applications_id_token_groups_check
        CHECK (id_token_groups IN ('none', 'all', 'assigned')),
    ADD CONSTRAINT applications_id_token_roles_check
        CHECK (id_token_roles IN ('none', 'assigned')),
    ADD CONSTRAINT applications_mfa_policy_check CHECK (mfa_policy IN ('inherit', 'required')),
    ADD CONSTRAINT applications_pkce_required_check
        CHECK (pkce_required OR client_type = 'confidential'),
    ADD CONSTRAINT applications_refresh_token_ttl_secs_check CHECK (refresh_token_ttl_secs > 0),
    ADD CONSTRAINT applications_refresh_ttl_max CHECK (refresh_token_ttl_secs <= 7776000),
    ADD CONSTRAINT applications_signing_alg_check CHECK (signing_alg IN ('RS256', 'ES256'));
ALTER TABLE app_required_permissions
    ADD CONSTRAINT app_required_permissions_check CHECK (
        (scope_id IS NOT NULL AND app_role_id IS NULL)
        OR (scope_id IS NULL AND app_role_id IS NOT NULL));
ALTER TABLE app_role_assignments
    ADD CONSTRAINT app_role_assignments_check CHECK (
        (user_id IS NOT NULL AND group_id IS NULL AND client_application_id IS NULL)
        OR (user_id IS NULL AND group_id IS NOT NULL AND client_application_id IS NULL)
        OR (user_id IS NULL AND group_id IS NULL AND client_application_id IS NOT NULL));
ALTER TABLE consent_grants
    ADD CONSTRAINT consent_grants_admin_grant_check CHECK (
        (user_id IS NULL AND admin_grant IS NOT NULL AND admin_grant = TRUE)
        OR (user_id IS NOT NULL AND admin_grant IS NULL));
ALTER TABLE signing_keys
    ADD CONSTRAINT signing_keys_alg_check CHECK (alg IN ('RS256', 'ES256')),
    ADD CONSTRAINT signing_keys_status_check CHECK (status IN ('next', 'active', 'retired')),
    ADD CONSTRAINT signing_keys_check CHECK (status <> 'active' OR activated_at IS NOT NULL),
    ADD CONSTRAINT signing_keys_check1 CHECK (
        status <> 'retired' OR (retired_at IS NOT NULL AND expires_at IS NOT NULL)),
    ADD CONSTRAINT signing_keys_slot_check CHECK (
        (status = 'retired' AND slot IS NULL)
        OR (status <> 'retired' AND slot IS NOT NULL AND slot = status));
ALTER TABLE login_transactions
    ADD CONSTRAINT login_transactions_stage_check CHECK (stage IN
        ('password', 'mfa', 'change_password', 'consent', 'link', 'mfa_enroll'));
ALTER TABLE audit_events
    ADD CONSTRAINT audit_events_actor_type_check
        CHECK (actor_type IN ('user', 'application', 'system', 'apply')),
    ADD CONSTRAINT audit_events_outcome_check CHECK (outcome IN ('success', 'failure'));
ALTER TABLE outbox
    ADD CONSTRAINT outbox_attempts_check CHECK (attempts >= 0),
    ADD CONSTRAINT outbox_channel_check CHECK (channel IN ('email', 'telegram', 'backchannel')),
    ADD CONSTRAINT outbox_check CHECK ((sent_at IS NULL AND dead_at IS NULL) OR body_enc IS NULL);
ALTER TABLE email_tokens
    ADD CONSTRAINT email_tokens_purpose_check
        CHECK (purpose IN ('verify', 'reset', 'invite', 'change')),
    ADD CONSTRAINT email_tokens_check CHECK (
        (purpose = 'change' AND new_email IS NOT NULL)
        OR (purpose <> 'change' AND new_email IS NULL));
ALTER TABLE notification_prefs
    ADD CONSTRAINT notification_prefs_event_check CHECK (event IN ('password_changed',
        'mfa_changed', 'email_changed', 'new_sign_in', 'token_reuse', 'identity_linked'));
ALTER TABLE webauthn_credentials
    ADD CONSTRAINT webauthn_credentials_alg_check CHECK (alg IN (-7, -8, -257)),
    ADD CONSTRAINT webauthn_credentials_sign_count_check
        CHECK (sign_count BETWEEN 0 AND 4294967295),
    ADD CONSTRAINT webauthn_credentials_check CHECK (backup_eligible OR NOT backup_state);
ALTER TABLE webauthn_challenges
    ADD CONSTRAINT webauthn_challenges_purpose_check
        CHECK (purpose IN ('register', 'login', 'reauth')),
    ADD CONSTRAINT webauthn_challenges_check CHECK (
        (purpose = 'login' AND tx_id IS NOT NULL)
        OR (purpose <> 'login' AND user_id IS NOT NULL AND tx_id IS NULL));
ALTER TABLE telegram_otps
    ADD CONSTRAINT telegram_otps_attempts_check CHECK (attempts BETWEEN 0 AND 5);
ALTER TABLE identity_providers
    ADD CONSTRAINT identity_providers_client_auth_check CHECK (client_auth IN ('post', 'basic')),
    ADD CONSTRAINT identity_providers_generation_check CHECK (generation >= 1),
    ADD CONSTRAINT identity_providers_hosted_domain_google
        CHECK (hosted_domain IS NULL OR kind = 'google'),
    ADD CONSTRAINT identity_providers_kind_check
        CHECK (kind IN ('oidc', 'google', 'entra', 'github')),
    ADD CONSTRAINT identity_providers_policy_check CHECK (policy IN ('jit', 'link_only', 'deny'));
ALTER TABLE federation_states
    ADD CONSTRAINT federation_states_purpose_check CHECK (purpose IN ('login', 'link')),
    ADD CONSTRAINT federation_states_check CHECK (
        (purpose = 'login' AND tx_id IS NOT NULL) OR (purpose <> 'login' AND tx_id IS NULL)),
    ADD CONSTRAINT federation_states_check1 CHECK (
        (purpose = 'link' AND session_id IS NOT NULL)
        OR (purpose <> 'link' AND session_id IS NULL)),
    ADD CONSTRAINT federation_states_check2 CHECK (
        (purpose = 'link' AND user_id IS NOT NULL) OR (purpose <> 'link' AND user_id IS NULL));
ALTER TABLE device_authorizations
    ADD CONSTRAINT device_authorizations_status_check
        CHECK (status IN ('pending', 'approved', 'denied')),
    ADD CONSTRAINT device_authorizations_interval_secs_check CHECK (interval_secs BETWEEN 1 AND 60),
    ADD CONSTRAINT device_authorizations_check CHECK (
        (status = 'pending' AND user_id IS NULL) OR (status <> 'pending' AND user_id IS NOT NULL)),
    ADD CONSTRAINT device_authorizations_check1 CHECK (
        (status = 'pending' AND decided_at IS NULL)
        OR (status <> 'pending' AND decided_at IS NOT NULL)),
    ADD CONSTRAINT device_authorizations_check2
        CHECK (status <> 'approved' OR auth_time IS NOT NULL),
    ADD CONSTRAINT device_authorizations_check3
        CHECK (consumed_at IS NULL OR status = 'approved'),
    ADD CONSTRAINT device_authorizations_approved_session_only_approved
        CHECK (approved_session_id IS NULL OR status = 'approved');

-- Lengths, in characters (formats such as the slug and scope-token
-- patterns are the application's).
ALTER TABLE tenants
    ADD CONSTRAINT tenants_slug_check CHECK (char_length(slug) BETWEEN 2 AND 63),
    ADD CONSTRAINT tenants_display_name_check CHECK (char_length(display_name) BETWEEN 1 AND 256);
ALTER TABLE users
    ADD CONSTRAINT users_email_check CHECK (char_length(email) BETWEEN 3 AND 254),
    ADD CONSTRAINT users_display_name_check CHECK (char_length(display_name) BETWEEN 1 AND 256);
ALTER TABLE retired_tenant_slugs
    ADD CONSTRAINT retired_tenant_slugs_slug_check CHECK (char_length(slug) BETWEEN 2 AND 63);
ALTER TABLE groups
    ADD CONSTRAINT groups_display_name_check CHECK (char_length(display_name) BETWEEN 1 AND 256);
ALTER TABLE applications
    ADD CONSTRAINT applications_client_id_check CHECK (char_length(client_id) BETWEEN 1 AND 128),
    ADD CONSTRAINT applications_display_name_check CHECK (char_length(display_name) BETWEEN 1 AND 256),
    ADD CONSTRAINT applications_backchannel_logout_uri_check CHECK (char_length(backchannel_logout_uri) BETWEEN 1 AND 2048);
ALTER TABLE app_scopes
    ADD CONSTRAINT app_scopes_value_check CHECK (char_length(value) BETWEEN 1 AND 120);
ALTER TABLE app_roles
    ADD CONSTRAINT app_roles_value_check CHECK (char_length(value) BETWEEN 1 AND 120),
    ADD CONSTRAINT app_roles_display_name_check CHECK (char_length(display_name) BETWEEN 1 AND 256);
ALTER TABLE outbox
    ADD CONSTRAINT outbox_recipient_check CHECK (char_length(recipient) BETWEEN 1 AND 320),
    ADD CONSTRAINT outbox_subject_check CHECK (char_length(subject) BETWEEN 1 AND 998);
ALTER TABLE email_tokens
    ADD CONSTRAINT email_tokens_email_check CHECK (char_length(email) BETWEEN 3 AND 254),
    ADD CONSTRAINT email_tokens_new_email_check CHECK (char_length(new_email) BETWEEN 3 AND 254);
ALTER TABLE webauthn_credentials
    ADD CONSTRAINT webauthn_credentials_rp_id_check CHECK (char_length(rp_id) BETWEEN 1 AND 253),
    ADD CONSTRAINT webauthn_credentials_name_check CHECK (char_length(name) BETWEEN 1 AND 64);
ALTER TABLE telegram_links
    ADD CONSTRAINT telegram_links_username_check CHECK (char_length(username) BETWEEN 1 AND 64);
ALTER TABLE identity_providers
    ADD CONSTRAINT identity_providers_name_check CHECK (char_length(name) BETWEEN 1 AND 64),
    ADD CONSTRAINT identity_providers_issuer_check CHECK (char_length(issuer) BETWEEN 1 AND 2048),
    ADD CONSTRAINT identity_providers_discovery_url_check CHECK (char_length(discovery_url) BETWEEN 1 AND 2048),
    ADD CONSTRAINT identity_providers_client_id_check CHECK (char_length(client_id) BETWEEN 1 AND 512),
    ADD CONSTRAINT identity_providers_mfa_acr_check CHECK (char_length(mfa_acr) BETWEEN 1 AND 256),
    ADD CONSTRAINT identity_providers_hosted_domain_check CHECK (char_length(hosted_domain) BETWEEN 1 AND 253);
ALTER TABLE user_identities
    ADD CONSTRAINT user_identities_subject_check CHECK (char_length(subject) BETWEEN 1 AND 255),
    ADD CONSTRAINT user_identities_email_check CHECK (char_length(email) BETWEEN 1 AND 320);
ALTER TABLE federation_states
    ADD CONSTRAINT federation_states_nonce_check CHECK (char_length(nonce) BETWEEN 1 AND 128);
ALTER TABLE idp_group_mappings
    ADD CONSTRAINT idp_group_mappings_claim_check CHECK (char_length(claim) BETWEEN 1 AND 64),
    ADD CONSTRAINT idp_group_mappings_value_check CHECK (char_length(value) BETWEEN 1 AND 256);
ALTER TABLE retired_tenant_slugs
    ADD CONSTRAINT retired_tenant_slugs_system_slot_check CHECK (system_slot = TRUE);

-- 8. The schema is now exactly the baseline's.
DELETE FROM seaql_migrations;
INSERT INTO seaql_migrations (version, applied_at)
VALUES ('m20261205_000001_baseline', extract(epoch FROM now())::bigint);

COMMIT;
