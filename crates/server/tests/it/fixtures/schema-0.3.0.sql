-- An oauth 0.3.0 database, for the 0.4.0 conversion test (schema_upgrade.rs):
-- pg_dump --schema-only --no-owner --no-privileges of a database migrated by
-- v0.3.0, then pg_dump --data-only --column-inserts of representative rows
-- (every column the conversion changes) and the 27 seaql_migrations rows.
-- psql meta-commands (\restrict) are stripped so it loads as plain SQL.
--
-- PostgreSQL database dump
--


-- Dumped from database version 18.7
-- Dumped by pg_dump version 18.7

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: retired_tenant_slugs_guard(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.retired_tenant_slugs_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'retired_tenant_slugs is append-only';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM tenants WHERE id = NEW.tenant_id AND is_system) THEN
        RAISE EXCEPTION 'only the system tenant retires slugs';
    END IF;
    RETURN NEW;
END;
$$;


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: app_required_permissions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_required_permissions (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    resource_application_id uuid NOT NULL,
    scope_id uuid,
    app_role_id uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    managed boolean DEFAULT false NOT NULL,
    CONSTRAINT app_required_permissions_check CHECK ((num_nonnulls(scope_id, app_role_id) = 1))
);


--
-- Name: app_role_assignments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_role_assignments (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    resource_application_id uuid NOT NULL,
    app_role_id uuid NOT NULL,
    user_id uuid,
    group_id uuid,
    client_application_id uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    managed boolean DEFAULT false NOT NULL,
    CONSTRAINT app_role_assignments_check CHECK ((num_nonnulls(user_id, group_id, client_application_id) = 1))
);


--
-- Name: app_roles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_roles (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    value text NOT NULL,
    display_name text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    allowed_member_types text[] NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    managed boolean DEFAULT false NOT NULL,
    CONSTRAINT app_roles_allowed_member_types_check CHECK (((cardinality(allowed_member_types) > 0) AND (allowed_member_types <@ ARRAY['user'::text, 'application'::text]))),
    CONSTRAINT app_roles_display_name_check CHECK (((length(display_name) >= 1) AND (length(display_name) <= 256))),
    CONSTRAINT app_roles_value_check CHECK ((value ~ '^[!#-\[\]-~]{1,120}$'::text))
);


--
-- Name: app_scopes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.app_scopes (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    value text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    admin_consent_required boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    managed boolean DEFAULT false NOT NULL,
    CONSTRAINT app_scopes_value_check CHECK ((value ~ '^[!#-\[\]-~]{1,120}$'::text))
);


--
-- Name: applications; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.applications (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    client_id text NOT NULL,
    display_name text NOT NULL,
    client_type text NOT NULL,
    builtin boolean DEFAULT false NOT NULL,
    redirect_uris text[] DEFAULT '{}'::text[] NOT NULL,
    post_logout_redirect_uris text[] DEFAULT '{}'::text[] NOT NULL,
    identifier_uri text,
    access_token_format text DEFAULT 'jwt'::text NOT NULL,
    signing_alg text DEFAULT 'RS256'::text NOT NULL,
    access_token_ttl_secs integer DEFAULT 3600 NOT NULL,
    refresh_token_ttl_secs integer DEFAULT 1209600 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    web_origins text[] DEFAULT '{}'::text[] NOT NULL,
    groups_claim_format text DEFAULT 'id'::text NOT NULL,
    device_code_enabled boolean DEFAULT false NOT NULL,
    mfa_policy text DEFAULT 'inherit'::text NOT NULL,
    assignment_required boolean DEFAULT false NOT NULL,
    backchannel_logout_uri text,
    backchannel_logout_session_required boolean DEFAULT false NOT NULL,
    id_token_groups text DEFAULT 'none'::text NOT NULL,
    managed boolean DEFAULT false NOT NULL,
    id_token_roles text DEFAULT 'none'::text NOT NULL,
    pkce_required boolean DEFAULT true NOT NULL,
    allow_localhost_redirect boolean DEFAULT false NOT NULL,
    CONSTRAINT applications_access_token_format_check CHECK ((access_token_format = ANY (ARRAY['jwt'::text, 'opaque'::text]))),
    CONSTRAINT applications_access_token_ttl_secs_check CHECK (((access_token_ttl_secs >= 300) AND (access_token_ttl_secs <= 86400))),
    CONSTRAINT applications_allow_localhost_redirect_check CHECK (((NOT allow_localhost_redirect) OR (client_type = 'public'::text))),
    CONSTRAINT applications_api_uri_is_own_client_id CHECK (((identifier_uri IS NULL) OR (lower(identifier_uri) !~~ 'api://%'::text) OR (identifier_uri = ('api://'::text || client_id)))),
    CONSTRAINT applications_backchannel_logout_uri_check CHECK (((length(backchannel_logout_uri) >= 1) AND (length(backchannel_logout_uri) <= 2048))),
    CONSTRAINT applications_client_id_check CHECK (((length(client_id) >= 1) AND (length(client_id) <= 128))),
    CONSTRAINT applications_client_type_check CHECK ((client_type = ANY (ARRAY['confidential'::text, 'public'::text]))),
    CONSTRAINT applications_display_name_check CHECK (((length(display_name) >= 1) AND (length(display_name) <= 256))),
    CONSTRAINT applications_groups_claim_format_check CHECK ((groups_claim_format = ANY (ARRAY['id'::text, 'name'::text]))),
    CONSTRAINT applications_id_token_groups_check CHECK ((id_token_groups = ANY (ARRAY['none'::text, 'all'::text, 'assigned'::text]))),
    CONSTRAINT applications_id_token_roles_check CHECK ((id_token_roles = ANY (ARRAY['none'::text, 'assigned'::text]))),
    CONSTRAINT applications_mfa_policy_check CHECK ((mfa_policy = ANY (ARRAY['inherit'::text, 'required'::text]))),
    CONSTRAINT applications_pkce_required_check CHECK ((pkce_required OR (client_type = 'confidential'::text))),
    CONSTRAINT applications_refresh_token_ttl_secs_check CHECK ((refresh_token_ttl_secs > 0)),
    CONSTRAINT applications_refresh_ttl_max CHECK ((refresh_token_ttl_secs <= 7776000)),
    CONSTRAINT applications_signing_alg_check CHECK ((signing_alg = ANY (ARRAY['RS256'::text, 'ES256'::text]))),
    CONSTRAINT applications_web_origins_count CHECK ((cardinality(web_origins) <= 32))
);


--
-- Name: audit_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_events (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    at timestamp with time zone DEFAULT now() NOT NULL,
    actor_type text NOT NULL,
    actor_id uuid,
    event_type text NOT NULL,
    target_type text,
    target_id uuid,
    outcome text NOT NULL,
    ip text,
    details jsonb DEFAULT '{}'::jsonb NOT NULL,
    CONSTRAINT audit_events_actor_type_check CHECK ((actor_type = ANY (ARRAY['user'::text, 'application'::text, 'system'::text, 'apply'::text]))),
    CONSTRAINT audit_events_event_type_check CHECK ((event_type ~ '^[a-z_]+(\.[a-z_]+)*$'::text)),
    CONSTRAINT audit_events_outcome_check CHECK ((outcome = ANY (ARRAY['success'::text, 'failure'::text]))),
    CONSTRAINT audit_events_target_type_check CHECK ((target_type ~ '^[a-z_]+$'::text))
);


--
-- Name: authorization_codes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.authorization_codes (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    code_hash bytea NOT NULL,
    application_id uuid NOT NULL,
    user_id uuid NOT NULL,
    session_id uuid NOT NULL,
    redirect_uri text NOT NULL,
    scopes text[] NOT NULL,
    resource_application_id uuid,
    nonce text,
    code_challenge text NOT NULL,
    amr text[] NOT NULL,
    auth_time timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    consumed_at timestamp with time zone,
    CONSTRAINT authorization_codes_code_hash_check CHECK ((length(code_hash) = 32))
);


--
-- Name: client_secrets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.client_secrets (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    secret_hash bytea NOT NULL,
    hint text NOT NULL,
    description text,
    expires_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expiry_notified_at timestamp with time zone,
    managed boolean DEFAULT false NOT NULL,
    CONSTRAINT client_secrets_secret_hash_check CHECK ((length(secret_hash) = 32))
);


--
-- Name: consent_grants; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.consent_grants (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    client_application_id uuid NOT NULL,
    resource_application_id uuid NOT NULL,
    user_id uuid,
    scopes text[] NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    managed boolean DEFAULT false NOT NULL
);


--
-- Name: device_authorizations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.device_authorizations (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    device_code_hash bytea NOT NULL,
    user_code_hash bytea NOT NULL,
    scopes text[] NOT NULL,
    resource_application_id uuid,
    status text DEFAULT 'pending'::text NOT NULL,
    user_id uuid,
    amr text[] DEFAULT '{}'::text[] NOT NULL,
    auth_time timestamp with time zone,
    interval_secs integer NOT NULL,
    last_polled_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    decided_at timestamp with time zone,
    consumed_at timestamp with time zone,
    approved_session_id uuid,
    CONSTRAINT device_authorizations_approved_session_only_approved CHECK (((approved_session_id IS NULL) OR (status = 'approved'::text))),
    CONSTRAINT device_authorizations_check CHECK (((status = 'pending'::text) = (user_id IS NULL))),
    CONSTRAINT device_authorizations_check1 CHECK (((status = 'pending'::text) = (decided_at IS NULL))),
    CONSTRAINT device_authorizations_check2 CHECK (((status <> 'approved'::text) OR (auth_time IS NOT NULL))),
    CONSTRAINT device_authorizations_check3 CHECK (((consumed_at IS NULL) OR (status = 'approved'::text))),
    CONSTRAINT device_authorizations_device_code_hash_check CHECK ((length(device_code_hash) = 32)),
    CONSTRAINT device_authorizations_interval_secs_check CHECK (((interval_secs >= 1) AND (interval_secs <= 60))),
    CONSTRAINT device_authorizations_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'approved'::text, 'denied'::text]))),
    CONSTRAINT device_authorizations_user_code_hash_check CHECK ((length(user_code_hash) = 32))
);


--
-- Name: directory_role_assignments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.directory_role_assignments (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    managed boolean DEFAULT false NOT NULL,
    CONSTRAINT directory_role_assignments_role_check CHECK ((role = ANY (ARRAY['GlobalAdmin'::text, 'ApplicationAdmin'::text, 'UserAdmin'::text])))
);


--
-- Name: email_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.email_tokens (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    token_hash bytea NOT NULL,
    purpose text NOT NULL,
    email text NOT NULL,
    new_email text,
    expires_at timestamp with time zone NOT NULL,
    consumed_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT email_tokens_check CHECK (((purpose = 'change'::text) = (new_email IS NOT NULL))),
    CONSTRAINT email_tokens_email_check CHECK (((length(email) >= 3) AND (length(email) <= 254))),
    CONSTRAINT email_tokens_new_email_check CHECK (((length(new_email) >= 3) AND (length(new_email) <= 254))),
    CONSTRAINT email_tokens_purpose_check CHECK ((purpose = ANY (ARRAY['verify'::text, 'reset'::text, 'invite'::text, 'change'::text]))),
    CONSTRAINT email_tokens_token_hash_check CHECK ((length(token_hash) = 32))
);


--
-- Name: federation_states; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.federation_states (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    tx_id uuid,
    idp_id uuid NOT NULL,
    state_hash bytea NOT NULL,
    binding_hash bytea NOT NULL,
    nonce text NOT NULL,
    pkce_verifier_sealed bytea NOT NULL,
    idp_generation bigint NOT NULL,
    purpose text NOT NULL,
    user_id uuid,
    session_id uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT federation_states_binding_hash_check CHECK ((length(binding_hash) = 32)),
    CONSTRAINT federation_states_check CHECK (((purpose = 'login'::text) = (tx_id IS NOT NULL))),
    CONSTRAINT federation_states_check1 CHECK (((purpose = 'link'::text) = (session_id IS NOT NULL))),
    CONSTRAINT federation_states_check2 CHECK (((purpose = 'link'::text) = (user_id IS NOT NULL))),
    CONSTRAINT federation_states_nonce_check CHECK (((length(nonce) >= 1) AND (length(nonce) <= 128))),
    CONSTRAINT federation_states_purpose_check CHECK ((purpose = ANY (ARRAY['login'::text, 'link'::text]))),
    CONSTRAINT federation_states_state_hash_check CHECK ((length(state_hash) = 32))
);


--
-- Name: group_members; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.group_members (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    user_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    manual boolean DEFAULT true NOT NULL,
    idp_id uuid,
    managed boolean DEFAULT false NOT NULL,
    CONSTRAINT group_members_source_check CHECK ((manual OR (idp_id IS NOT NULL)))
);


--
-- Name: group_nestings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.group_nestings (
    tenant_id uuid NOT NULL,
    group_id uuid NOT NULL,
    member_group_id uuid NOT NULL,
    managed boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT group_nestings_not_self CHECK ((group_id <> member_group_id))
);


--
-- Name: groups; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.groups (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    display_name text NOT NULL,
    description text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    managed boolean DEFAULT false NOT NULL,
    CONSTRAINT groups_display_name_check CHECK (((length(display_name) >= 1) AND (length(display_name) <= 256)))
);


--
-- Name: identity_providers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.identity_providers (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    kind text DEFAULT 'oidc'::text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    visible boolean DEFAULT true NOT NULL,
    issuer text NOT NULL,
    discovery_url text,
    client_id text NOT NULL,
    client_secret_sealed bytea,
    client_auth text DEFAULT 'post'::text NOT NULL,
    scopes text[] DEFAULT '{openid,email,profile}'::text[] NOT NULL,
    policy text DEFAULT 'link_only'::text NOT NULL,
    trust_upstream_mfa boolean DEFAULT false NOT NULL,
    mfa_acr text,
    email_domains text[] DEFAULT '{}'::text[] NOT NULL,
    generation bigint DEFAULT 1 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    hosted_domain text,
    allowed_tenants text[] DEFAULT '{}'::text[] NOT NULL,
    trust_upstream_email boolean DEFAULT false NOT NULL,
    managed boolean DEFAULT false NOT NULL,
    CONSTRAINT identity_providers_allowed_tenants_check CHECK ((cardinality(allowed_tenants) <= 50)),
    CONSTRAINT identity_providers_allowed_tenants_entra CHECK (((cardinality(allowed_tenants) = 0) OR (kind = 'entra'::text))),
    CONSTRAINT identity_providers_client_auth_check CHECK ((client_auth = ANY (ARRAY['post'::text, 'basic'::text]))),
    CONSTRAINT identity_providers_client_id_check CHECK (((length(client_id) >= 1) AND (length(client_id) <= 512))),
    CONSTRAINT identity_providers_discovery_url_check CHECK (((length(discovery_url) >= 1) AND (length(discovery_url) <= 2048))),
    CONSTRAINT identity_providers_generation_check CHECK ((generation >= 1)),
    CONSTRAINT identity_providers_hosted_domain_check CHECK (((length(hosted_domain) >= 1) AND (length(hosted_domain) <= 253))),
    CONSTRAINT identity_providers_hosted_domain_google CHECK (((hosted_domain IS NULL) OR (kind = 'google'::text))),
    CONSTRAINT identity_providers_issuer_check CHECK (((length(issuer) >= 1) AND (length(issuer) <= 2048))),
    CONSTRAINT identity_providers_kind_check CHECK ((kind = ANY (ARRAY['oidc'::text, 'google'::text, 'entra'::text, 'github'::text]))),
    CONSTRAINT identity_providers_mfa_acr_check CHECK (((length(mfa_acr) >= 1) AND (length(mfa_acr) <= 256))),
    CONSTRAINT identity_providers_name_check CHECK (((length(name) >= 1) AND (length(name) <= 64))),
    CONSTRAINT identity_providers_policy_check CHECK ((policy = ANY (ARRAY['jit'::text, 'link_only'::text, 'deny'::text])))
);


--
-- Name: idp_group_mappings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.idp_group_mappings (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    idp_id uuid NOT NULL,
    claim text NOT NULL,
    value text NOT NULL,
    group_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT idp_group_mappings_claim_check CHECK ((claim ~ '^[A-Za-z0-9_.:/-]{1,64}$'::text)),
    CONSTRAINT idp_group_mappings_value_check CHECK (((octet_length(value) >= 1) AND (octet_length(value) <= 256)))
);


--
-- Name: known_devices; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.known_devices (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    device_hash bytea NOT NULL,
    user_agent text,
    first_seen timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT known_devices_device_hash_check CHECK ((length(device_hash) = 32))
);


--
-- Name: login_transactions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.login_transactions (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    application_id uuid NOT NULL,
    params jsonb NOT NULL,
    stage text NOT NULL,
    user_id uuid,
    amr text[] DEFAULT '{}'::text[] NOT NULL,
    auth_time timestamp with time zone,
    session_id uuid,
    binding_hash bytea NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    pending_identity jsonb,
    federated jsonb,
    step_up boolean DEFAULT false NOT NULL,
    CONSTRAINT login_transactions_binding_hash_check CHECK ((length(binding_hash) = 32)),
    CONSTRAINT login_transactions_stage_check CHECK ((stage = ANY (ARRAY['password'::text, 'mfa'::text, 'change_password'::text, 'consent'::text, 'link'::text, 'mfa_enroll'::text])))
);


--
-- Name: notification_prefs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.notification_prefs (
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    event text NOT NULL,
    email boolean DEFAULT true NOT NULL,
    telegram boolean DEFAULT true NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT notification_prefs_event_check CHECK ((event = ANY (ARRAY['password_changed'::text, 'mfa_changed'::text, 'email_changed'::text, 'new_sign_in'::text, 'token_reuse'::text, 'identity_linked'::text])))
);


--
-- Name: opaque_access_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.opaque_access_tokens (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    token_hash bytea NOT NULL,
    application_id uuid NOT NULL,
    resource_application_id uuid,
    user_id uuid,
    authorization_code_id uuid,
    family_id uuid,
    claims jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    CONSTRAINT opaque_access_tokens_token_hash_check CHECK ((length(token_hash) = 32))
);


--
-- Name: outbox; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.outbox (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    channel text NOT NULL,
    recipient text NOT NULL,
    kind text NOT NULL,
    subject text NOT NULL,
    body_enc bytea,
    attempts integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp with time zone DEFAULT now() NOT NULL,
    last_error text,
    sent_at timestamp with time zone,
    dead_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT outbox_attempts_check CHECK ((attempts >= 0)),
    CONSTRAINT outbox_channel_check CHECK ((channel = ANY (ARRAY['email'::text, 'telegram'::text, 'backchannel'::text]))),
    CONSTRAINT outbox_check CHECK ((((sent_at IS NULL) AND (dead_at IS NULL)) OR (body_enc IS NULL))),
    CONSTRAINT outbox_kind_check CHECK ((kind ~ '^[a-z_]+$'::text)),
    CONSTRAINT outbox_last_error_check CHECK ((last_error ~ '^[a-z_]+$'::text)),
    CONSTRAINT outbox_recipient_check CHECK (((length(recipient) >= 1) AND (length(recipient) <= 320))),
    CONSTRAINT outbox_subject_check CHECK (((length(subject) >= 1) AND (length(subject) <= 998)))
);


--
-- Name: rate_limit_buckets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.rate_limit_buckets (
    tenant_id uuid NOT NULL,
    key_hash bytea NOT NULL,
    window_start timestamp with time zone NOT NULL,
    count integer NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT rate_limit_buckets_key_hash_check CHECK ((length(key_hash) = 32))
);


--
-- Name: refresh_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.refresh_tokens (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    token_hash bytea NOT NULL,
    family_id uuid NOT NULL,
    application_id uuid NOT NULL,
    user_id uuid NOT NULL,
    session_id uuid NOT NULL,
    authorization_code_id uuid,
    scopes text[] NOT NULL,
    resource_application_id uuid,
    amr text[] NOT NULL,
    auth_time timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    rotated_at timestamp with time zone,
    revoked_at timestamp with time zone,
    CONSTRAINT refresh_tokens_token_hash_check CHECK ((length(token_hash) = 32))
);


--
-- Name: retired_tenant_slugs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.retired_tenant_slugs (
    slug text NOT NULL,
    tenant_id uuid NOT NULL,
    retired_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT retired_tenant_slugs_slug_check CHECK ((slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'::text))
);


--
-- Name: seaql_migrations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.seaql_migrations (
    version character varying NOT NULL,
    applied_at bigint NOT NULL
);


--
-- Name: session_clients; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.session_clients (
    tenant_id uuid NOT NULL,
    session_id uuid NOT NULL,
    application_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: sessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.sessions (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    token_hash bytea NOT NULL,
    amr text[] NOT NULL,
    auth_time timestamp with time zone NOT NULL,
    ip text,
    user_agent text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT sessions_token_hash_check CHECK ((length(token_hash) = 32))
);


--
-- Name: signing_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.signing_keys (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    kid text NOT NULL,
    alg text NOT NULL,
    status text NOT NULL,
    private_key_enc bytea NOT NULL,
    public_jwk jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    activated_at timestamp with time zone,
    retired_at timestamp with time zone,
    expires_at timestamp with time zone,
    CONSTRAINT signing_keys_alg_check CHECK ((alg = ANY (ARRAY['RS256'::text, 'ES256'::text]))),
    CONSTRAINT signing_keys_check CHECK (((status <> 'active'::text) OR (activated_at IS NOT NULL))),
    CONSTRAINT signing_keys_check1 CHECK (((status <> 'retired'::text) OR ((retired_at IS NOT NULL) AND (expires_at IS NOT NULL)))),
    CONSTRAINT signing_keys_status_check CHECK ((status = ANY (ARRAY['next'::text, 'active'::text, 'retired'::text])))
);


--
-- Name: telegram_link_codes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.telegram_link_codes (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    code_hash bytea NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT telegram_link_codes_code_hash_check CHECK ((length(code_hash) = 32))
);


--
-- Name: telegram_links; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.telegram_links (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    chat_id bigint NOT NULL,
    username text,
    linked_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT telegram_links_username_check CHECK (((length(username) >= 1) AND (length(username) <= 64)))
);


--
-- Name: telegram_otps; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.telegram_otps (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    tx_id uuid NOT NULL,
    user_id uuid NOT NULL,
    code_hash bytea NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    sent_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT telegram_otps_attempts_check CHECK (((attempts >= 0) AND (attempts <= 5))),
    CONSTRAINT telegram_otps_code_hash_check CHECK ((length(code_hash) = 32))
);


--
-- Name: tenants; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tenants (
    id uuid NOT NULL,
    slug text NOT NULL,
    display_name text NOT NULL,
    is_system boolean DEFAULT false NOT NULL,
    disabled boolean DEFAULT false NOT NULL,
    audit_retention_days integer DEFAULT 90 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    mfa_policy text DEFAULT 'optional'::text NOT NULL,
    logout_revokes_refresh_tokens boolean DEFAULT true NOT NULL,
    allow_non_expiring_secrets boolean DEFAULT false NOT NULL,
    CONSTRAINT tenants_audit_retention_days_check CHECK ((audit_retention_days > 0)),
    CONSTRAINT tenants_display_name_check CHECK (((length(display_name) >= 1) AND (length(display_name) <= 256))),
    CONSTRAINT tenants_mfa_policy_check CHECK ((mfa_policy = ANY (ARRAY['optional'::text, 'required'::text]))),
    CONSTRAINT tenants_slug_check CHECK ((slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'::text))
);


--
-- Name: user_identities; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_identities (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    idp_id uuid NOT NULL,
    subject text NOT NULL,
    email text,
    linked_at timestamp with time zone DEFAULT now() NOT NULL,
    last_used_at timestamp with time zone,
    CONSTRAINT user_identities_email_check CHECK (((length(email) >= 1) AND (length(email) <= 320))),
    CONSTRAINT user_identities_subject_check CHECK (((length(subject) >= 1) AND (length(subject) <= 255)))
);


--
-- Name: user_recovery_codes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_recovery_codes (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    code_hash bytea NOT NULL,
    used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT user_recovery_codes_code_hash_check CHECK ((length(code_hash) = 32))
);


--
-- Name: user_totp; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_totp (
    user_id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    secret_enc bytea NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    confirmed_at timestamp with time zone,
    last_used_step bigint
);


--
-- Name: users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.users (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_type text DEFAULT 'member'::text NOT NULL,
    email text NOT NULL,
    email_verified boolean DEFAULT false NOT NULL,
    display_name text NOT NULL,
    password_hash text,
    must_change_password boolean DEFAULT false NOT NULL,
    disabled boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    first_device_at timestamp with time zone,
    webauthn_handle bytea,
    managed boolean DEFAULT false NOT NULL,
    CONSTRAINT users_display_name_check CHECK (((length(display_name) >= 1) AND (length(display_name) <= 256))),
    CONSTRAINT users_email_check CHECK (((length(email) >= 3) AND (length(email) <= 254))),
    CONSTRAINT users_user_type_check CHECK ((user_type = ANY (ARRAY['member'::text, 'guest'::text]))),
    CONSTRAINT users_webauthn_handle_check CHECK ((length(webauthn_handle) = 32))
);


--
-- Name: webauthn_challenges; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.webauthn_challenges (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    challenge_hash bytea NOT NULL,
    purpose text NOT NULL,
    user_id uuid,
    tx_id uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT webauthn_challenges_challenge_hash_check CHECK ((length(challenge_hash) = 32)),
    CONSTRAINT webauthn_challenges_check CHECK (
CASE purpose
    WHEN 'login'::text THEN (tx_id IS NOT NULL)
    ELSE ((user_id IS NOT NULL) AND (tx_id IS NULL))
END),
    CONSTRAINT webauthn_challenges_purpose_check CHECK ((purpose = ANY (ARRAY['register'::text, 'login'::text, 'reauth'::text])))
);


--
-- Name: webauthn_credentials; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.webauthn_credentials (
    id uuid NOT NULL,
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    credential_id bytea NOT NULL,
    public_key bytea NOT NULL,
    alg integer NOT NULL,
    sign_count bigint DEFAULT 0 NOT NULL,
    rp_id text NOT NULL,
    transports text[] DEFAULT '{}'::text[] NOT NULL,
    aaguid uuid NOT NULL,
    name text NOT NULL,
    backup_eligible boolean NOT NULL,
    backup_state boolean NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_used_at timestamp with time zone,
    CONSTRAINT webauthn_credentials_alg_check CHECK ((alg = ANY (ARRAY['-7'::integer, '-8'::integer, '-257'::integer]))),
    CONSTRAINT webauthn_credentials_check CHECK ((backup_eligible OR (NOT backup_state))),
    CONSTRAINT webauthn_credentials_credential_id_check CHECK (((length(credential_id) >= 1) AND (length(credential_id) <= 1023))),
    CONSTRAINT webauthn_credentials_name_check CHECK (((length(name) >= 1) AND (length(name) <= 64))),
    CONSTRAINT webauthn_credentials_public_key_check CHECK (((length(public_key) >= 1) AND (length(public_key) <= 2048))),
    CONSTRAINT webauthn_credentials_rp_id_check CHECK (((length(rp_id) >= 1) AND (length(rp_id) <= 253))),
    CONSTRAINT webauthn_credentials_sign_count_check CHECK (((sign_count >= 0) AND (sign_count <= '4294967295'::bigint))),
    CONSTRAINT webauthn_credentials_transports_check CHECK ((cardinality(transports) <= 8))
);


--
-- Name: app_required_permissions app_required_permissions_application_id_scope_id_app_role_i_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_required_permissions
    ADD CONSTRAINT app_required_permissions_application_id_scope_id_app_role_i_key UNIQUE NULLS NOT DISTINCT (application_id, scope_id, app_role_id);


--
-- Name: app_required_permissions app_required_permissions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_required_permissions
    ADD CONSTRAINT app_required_permissions_pkey PRIMARY KEY (id);


--
-- Name: app_role_assignments app_role_assignments_app_role_id_user_id_group_id_client_ap_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_role_assignments
    ADD CONSTRAINT app_role_assignments_app_role_id_user_id_group_id_client_ap_key UNIQUE NULLS NOT DISTINCT (app_role_id, user_id, group_id, client_application_id);


--
-- Name: app_role_assignments app_role_assignments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_role_assignments
    ADD CONSTRAINT app_role_assignments_pkey PRIMARY KEY (id);


--
-- Name: app_roles app_roles_application_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_roles
    ADD CONSTRAINT app_roles_application_id_id_key UNIQUE (application_id, id);


--
-- Name: app_roles app_roles_application_id_value_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_roles
    ADD CONSTRAINT app_roles_application_id_value_key UNIQUE (application_id, value);


--
-- Name: app_roles app_roles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_roles
    ADD CONSTRAINT app_roles_pkey PRIMARY KEY (id);


--
-- Name: app_scopes app_scopes_application_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_scopes
    ADD CONSTRAINT app_scopes_application_id_id_key UNIQUE (application_id, id);


--
-- Name: app_scopes app_scopes_application_id_value_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_scopes
    ADD CONSTRAINT app_scopes_application_id_value_key UNIQUE (application_id, value);


--
-- Name: app_scopes app_scopes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_scopes
    ADD CONSTRAINT app_scopes_pkey PRIMARY KEY (id);


--
-- Name: applications applications_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.applications
    ADD CONSTRAINT applications_pkey PRIMARY KEY (id);


--
-- Name: applications applications_tenant_id_client_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.applications
    ADD CONSTRAINT applications_tenant_id_client_id_key UNIQUE (tenant_id, client_id);


--
-- Name: applications applications_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.applications
    ADD CONSTRAINT applications_tenant_id_id_key UNIQUE (tenant_id, id);


--
-- Name: applications applications_tenant_id_identifier_uri_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.applications
    ADD CONSTRAINT applications_tenant_id_identifier_uri_key UNIQUE (tenant_id, identifier_uri);


--
-- Name: audit_events audit_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_events
    ADD CONSTRAINT audit_events_pkey PRIMARY KEY (id);


--
-- Name: authorization_codes authorization_codes_code_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.authorization_codes
    ADD CONSTRAINT authorization_codes_code_hash_key UNIQUE (code_hash);


--
-- Name: authorization_codes authorization_codes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.authorization_codes
    ADD CONSTRAINT authorization_codes_pkey PRIMARY KEY (id);


--
-- Name: client_secrets client_secrets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_secrets
    ADD CONSTRAINT client_secrets_pkey PRIMARY KEY (id);


--
-- Name: consent_grants consent_grants_client_application_id_resource_application_i_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.consent_grants
    ADD CONSTRAINT consent_grants_client_application_id_resource_application_i_key UNIQUE NULLS NOT DISTINCT (client_application_id, resource_application_id, user_id);


--
-- Name: consent_grants consent_grants_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.consent_grants
    ADD CONSTRAINT consent_grants_pkey PRIMARY KEY (id);


--
-- Name: device_authorizations device_authorizations_device_code_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_authorizations
    ADD CONSTRAINT device_authorizations_device_code_hash_key UNIQUE (device_code_hash);


--
-- Name: device_authorizations device_authorizations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_authorizations
    ADD CONSTRAINT device_authorizations_pkey PRIMARY KEY (id);


--
-- Name: device_authorizations device_authorizations_tenant_id_user_code_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_authorizations
    ADD CONSTRAINT device_authorizations_tenant_id_user_code_hash_key UNIQUE (tenant_id, user_code_hash);


--
-- Name: directory_role_assignments directory_role_assignments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.directory_role_assignments
    ADD CONSTRAINT directory_role_assignments_pkey PRIMARY KEY (id);


--
-- Name: directory_role_assignments directory_role_assignments_tenant_id_user_id_role_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.directory_role_assignments
    ADD CONSTRAINT directory_role_assignments_tenant_id_user_id_role_key UNIQUE (tenant_id, user_id, role);


--
-- Name: email_tokens email_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_tokens
    ADD CONSTRAINT email_tokens_pkey PRIMARY KEY (id);


--
-- Name: email_tokens email_tokens_token_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_tokens
    ADD CONSTRAINT email_tokens_token_hash_key UNIQUE (token_hash);


--
-- Name: federation_states federation_states_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.federation_states
    ADD CONSTRAINT federation_states_pkey PRIMARY KEY (id);


--
-- Name: federation_states federation_states_state_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.federation_states
    ADD CONSTRAINT federation_states_state_hash_key UNIQUE (state_hash);


--
-- Name: group_members group_members_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_members
    ADD CONSTRAINT group_members_pkey PRIMARY KEY (group_id, user_id);


--
-- Name: group_nestings group_nestings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_nestings
    ADD CONSTRAINT group_nestings_pkey PRIMARY KEY (group_id, member_group_id);


--
-- Name: groups groups_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.groups
    ADD CONSTRAINT groups_pkey PRIMARY KEY (id);


--
-- Name: groups groups_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.groups
    ADD CONSTRAINT groups_tenant_id_id_key UNIQUE (tenant_id, id);


--
-- Name: identity_providers identity_providers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identity_providers
    ADD CONSTRAINT identity_providers_pkey PRIMARY KEY (id);


--
-- Name: identity_providers identity_providers_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identity_providers
    ADD CONSTRAINT identity_providers_tenant_id_id_key UNIQUE (tenant_id, id);


--
-- Name: identity_providers identity_providers_tenant_id_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identity_providers
    ADD CONSTRAINT identity_providers_tenant_id_name_key UNIQUE (tenant_id, name);


--
-- Name: idp_group_mappings idp_group_mappings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_group_mappings
    ADD CONSTRAINT idp_group_mappings_pkey PRIMARY KEY (id);


--
-- Name: idp_group_mappings idp_group_mappings_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_group_mappings
    ADD CONSTRAINT idp_group_mappings_tenant_id_id_key UNIQUE (tenant_id, id);


--
-- Name: idp_group_mappings idp_group_mappings_tenant_id_idp_id_claim_value_group_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_group_mappings
    ADD CONSTRAINT idp_group_mappings_tenant_id_idp_id_claim_value_group_id_key UNIQUE (tenant_id, idp_id, claim, value, group_id);


--
-- Name: known_devices known_devices_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.known_devices
    ADD CONSTRAINT known_devices_pkey PRIMARY KEY (id);


--
-- Name: known_devices known_devices_tenant_id_user_id_device_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.known_devices
    ADD CONSTRAINT known_devices_tenant_id_user_id_device_hash_key UNIQUE (tenant_id, user_id, device_hash);


--
-- Name: login_transactions login_transactions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.login_transactions
    ADD CONSTRAINT login_transactions_pkey PRIMARY KEY (id);


--
-- Name: login_transactions login_transactions_tenant_id_id; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.login_transactions
    ADD CONSTRAINT login_transactions_tenant_id_id UNIQUE (tenant_id, id);


--
-- Name: notification_prefs notification_prefs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notification_prefs
    ADD CONSTRAINT notification_prefs_pkey PRIMARY KEY (tenant_id, user_id, event);


--
-- Name: opaque_access_tokens opaque_access_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.opaque_access_tokens
    ADD CONSTRAINT opaque_access_tokens_pkey PRIMARY KEY (id);


--
-- Name: opaque_access_tokens opaque_access_tokens_token_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.opaque_access_tokens
    ADD CONSTRAINT opaque_access_tokens_token_hash_key UNIQUE (token_hash);


--
-- Name: outbox outbox_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.outbox
    ADD CONSTRAINT outbox_pkey PRIMARY KEY (id);


--
-- Name: rate_limit_buckets rate_limit_buckets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.rate_limit_buckets
    ADD CONSTRAINT rate_limit_buckets_pkey PRIMARY KEY (tenant_id, key_hash, window_start);


--
-- Name: refresh_tokens refresh_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.refresh_tokens
    ADD CONSTRAINT refresh_tokens_pkey PRIMARY KEY (id);


--
-- Name: refresh_tokens refresh_tokens_token_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.refresh_tokens
    ADD CONSTRAINT refresh_tokens_token_hash_key UNIQUE (token_hash);


--
-- Name: retired_tenant_slugs retired_tenant_slugs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.retired_tenant_slugs
    ADD CONSTRAINT retired_tenant_slugs_pkey PRIMARY KEY (slug);


--
-- Name: seaql_migrations seaql_migrations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.seaql_migrations
    ADD CONSTRAINT seaql_migrations_pkey PRIMARY KEY (version);


--
-- Name: session_clients session_clients_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.session_clients
    ADD CONSTRAINT session_clients_pkey PRIMARY KEY (session_id, application_id);


--
-- Name: sessions sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT sessions_pkey PRIMARY KEY (id);


--
-- Name: sessions sessions_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT sessions_tenant_id_id_key UNIQUE (tenant_id, id);


--
-- Name: sessions sessions_token_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT sessions_token_hash_key UNIQUE (token_hash);


--
-- Name: signing_keys signing_keys_kid_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signing_keys
    ADD CONSTRAINT signing_keys_kid_key UNIQUE (kid);


--
-- Name: signing_keys signing_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signing_keys
    ADD CONSTRAINT signing_keys_pkey PRIMARY KEY (id);


--
-- Name: telegram_link_codes telegram_link_codes_code_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.telegram_link_codes
    ADD CONSTRAINT telegram_link_codes_code_hash_key UNIQUE (code_hash);


--
-- Name: telegram_link_codes telegram_link_codes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.telegram_link_codes
    ADD CONSTRAINT telegram_link_codes_pkey PRIMARY KEY (id);


--
-- Name: telegram_links telegram_links_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.telegram_links
    ADD CONSTRAINT telegram_links_pkey PRIMARY KEY (id);


--
-- Name: telegram_links telegram_links_tenant_id_user_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.telegram_links
    ADD CONSTRAINT telegram_links_tenant_id_user_id_key UNIQUE (tenant_id, user_id);


--
-- Name: telegram_otps telegram_otps_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.telegram_otps
    ADD CONSTRAINT telegram_otps_pkey PRIMARY KEY (id);


--
-- Name: telegram_otps telegram_otps_tenant_id_tx_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.telegram_otps
    ADD CONSTRAINT telegram_otps_tenant_id_tx_id_key UNIQUE (tenant_id, tx_id);


--
-- Name: tenants tenants_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenants
    ADD CONSTRAINT tenants_pkey PRIMARY KEY (id);


--
-- Name: tenants tenants_slug_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tenants
    ADD CONSTRAINT tenants_slug_key UNIQUE (slug);


--
-- Name: user_identities user_identities_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_identities
    ADD CONSTRAINT user_identities_pkey PRIMARY KEY (id);


--
-- Name: user_identities user_identities_tenant_id_idp_id_subject_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_identities
    ADD CONSTRAINT user_identities_tenant_id_idp_id_subject_key UNIQUE (tenant_id, idp_id, subject);


--
-- Name: user_identities user_identities_tenant_id_user_id_idp_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_identities
    ADD CONSTRAINT user_identities_tenant_id_user_id_idp_id_key UNIQUE (tenant_id, user_id, idp_id);


--
-- Name: user_recovery_codes user_recovery_codes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_recovery_codes
    ADD CONSTRAINT user_recovery_codes_pkey PRIMARY KEY (id);


--
-- Name: user_totp user_totp_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_totp
    ADD CONSTRAINT user_totp_pkey PRIMARY KEY (user_id);


--
-- Name: users users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);


--
-- Name: users users_tenant_id_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_tenant_id_id_key UNIQUE (tenant_id, id);


--
-- Name: webauthn_challenges webauthn_challenges_challenge_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webauthn_challenges
    ADD CONSTRAINT webauthn_challenges_challenge_hash_key UNIQUE (challenge_hash);


--
-- Name: webauthn_challenges webauthn_challenges_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webauthn_challenges
    ADD CONSTRAINT webauthn_challenges_pkey PRIMARY KEY (id);


--
-- Name: webauthn_credentials webauthn_credentials_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webauthn_credentials
    ADD CONSTRAINT webauthn_credentials_pkey PRIMARY KEY (id);


--
-- Name: webauthn_credentials webauthn_credentials_tenant_id_credential_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webauthn_credentials
    ADD CONSTRAINT webauthn_credentials_tenant_id_credential_id_key UNIQUE (tenant_id, credential_id);


--
-- Name: app_required_permissions_resource; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_required_permissions_resource ON public.app_required_permissions USING btree (tenant_id, resource_application_id);


--
-- Name: app_required_permissions_role; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_required_permissions_role ON public.app_required_permissions USING btree (app_role_id);


--
-- Name: app_required_permissions_scope; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_required_permissions_scope ON public.app_required_permissions USING btree (scope_id);


--
-- Name: app_role_assignments_client; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_role_assignments_client ON public.app_role_assignments USING btree (tenant_id, client_application_id) WHERE (client_application_id IS NOT NULL);


--
-- Name: app_role_assignments_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_role_assignments_group ON public.app_role_assignments USING btree (tenant_id, group_id) WHERE (group_id IS NOT NULL);


--
-- Name: app_role_assignments_resource; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_role_assignments_resource ON public.app_role_assignments USING btree (tenant_id, resource_application_id);


--
-- Name: app_role_assignments_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX app_role_assignments_user ON public.app_role_assignments USING btree (tenant_id, user_id) WHERE (user_id IS NOT NULL);


--
-- Name: audit_events_actor; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX audit_events_actor ON public.audit_events USING btree (tenant_id, actor_id, id DESC) WHERE (actor_id IS NOT NULL);


--
-- Name: audit_events_target; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX audit_events_target ON public.audit_events USING btree (tenant_id, target_id, id DESC) WHERE (target_id IS NOT NULL);


--
-- Name: audit_events_tenant_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX audit_events_tenant_at ON public.audit_events USING btree (tenant_id, at);


--
-- Name: audit_events_tenant_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX audit_events_tenant_id ON public.audit_events USING btree (tenant_id, id DESC);


--
-- Name: authorization_codes_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX authorization_codes_expires ON public.authorization_codes USING btree (expires_at);


--
-- Name: client_secrets_app; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX client_secrets_app ON public.client_secrets USING btree (tenant_id, application_id);


--
-- Name: client_secrets_expiry_pending_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX client_secrets_expiry_pending_idx ON public.client_secrets USING btree (expires_at) WHERE ((expires_at IS NOT NULL) AND (expiry_notified_at IS NULL));


--
-- Name: consent_grants_resource; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX consent_grants_resource ON public.consent_grants USING btree (tenant_id, resource_application_id);


--
-- Name: consent_grants_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX consent_grants_user ON public.consent_grants USING btree (tenant_id, user_id) WHERE (user_id IS NOT NULL);


--
-- Name: device_authorizations_app; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX device_authorizations_app ON public.device_authorizations USING btree (tenant_id, application_id);


--
-- Name: device_authorizations_approved_session; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX device_authorizations_approved_session ON public.device_authorizations USING btree (tenant_id, approved_session_id) WHERE (approved_session_id IS NOT NULL);


--
-- Name: device_authorizations_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX device_authorizations_expires ON public.device_authorizations USING btree (expires_at);


--
-- Name: device_authorizations_resource; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX device_authorizations_resource ON public.device_authorizations USING btree (tenant_id, resource_application_id) WHERE (resource_application_id IS NOT NULL);


--
-- Name: device_authorizations_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX device_authorizations_user ON public.device_authorizations USING btree (tenant_id, user_id) WHERE (user_id IS NOT NULL);


--
-- Name: email_tokens_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX email_tokens_expires ON public.email_tokens USING btree (expires_at);


--
-- Name: email_tokens_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX email_tokens_user ON public.email_tokens USING btree (tenant_id, user_id, purpose);


--
-- Name: federation_states_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX federation_states_expires ON public.federation_states USING btree (expires_at);


--
-- Name: federation_states_idp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX federation_states_idp ON public.federation_states USING btree (tenant_id, idp_id);


--
-- Name: federation_states_tx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX federation_states_tx ON public.federation_states USING btree (tenant_id, tx_id);


--
-- Name: federation_states_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX federation_states_user ON public.federation_states USING btree (tenant_id, user_id);


--
-- Name: group_members_idp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX group_members_idp ON public.group_members USING btree (tenant_id, idp_id, user_id) WHERE (idp_id IS NOT NULL);


--
-- Name: group_members_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX group_members_user ON public.group_members USING btree (tenant_id, user_id);


--
-- Name: group_nestings_member; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX group_nestings_member ON public.group_nestings USING btree (tenant_id, member_group_id);


--
-- Name: groups_tenant_id_lower_display_name_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX groups_tenant_id_lower_display_name_key ON public.groups USING btree (tenant_id, lower(display_name));


--
-- Name: idp_group_mappings_group; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idp_group_mappings_group ON public.idp_group_mappings USING btree (tenant_id, group_id);


--
-- Name: known_devices_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX known_devices_expires ON public.known_devices USING btree (expires_at);


--
-- Name: login_transactions_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX login_transactions_expires ON public.login_transactions USING btree (expires_at);


--
-- Name: opaque_access_tokens_code; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX opaque_access_tokens_code ON public.opaque_access_tokens USING btree (authorization_code_id) WHERE (authorization_code_id IS NOT NULL);


--
-- Name: opaque_access_tokens_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX opaque_access_tokens_expires ON public.opaque_access_tokens USING btree (expires_at);


--
-- Name: opaque_access_tokens_family; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX opaque_access_tokens_family ON public.opaque_access_tokens USING btree (family_id) WHERE (family_id IS NOT NULL);


--
-- Name: opaque_access_tokens_grant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX opaque_access_tokens_grant ON public.opaque_access_tokens USING btree (tenant_id, application_id, resource_application_id);


--
-- Name: outbox_due; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX outbox_due ON public.outbox USING btree (channel, next_attempt_at) WHERE ((sent_at IS NULL) AND (dead_at IS NULL));


--
-- Name: outbox_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX outbox_expires ON public.outbox USING btree (expires_at);


--
-- Name: rate_limit_buckets_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX rate_limit_buckets_expires ON public.rate_limit_buckets USING btree (expires_at);


--
-- Name: refresh_tokens_code; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX refresh_tokens_code ON public.refresh_tokens USING btree (authorization_code_id) WHERE (authorization_code_id IS NOT NULL);


--
-- Name: refresh_tokens_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX refresh_tokens_expires ON public.refresh_tokens USING btree (expires_at);


--
-- Name: refresh_tokens_family; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX refresh_tokens_family ON public.refresh_tokens USING btree (family_id);


--
-- Name: refresh_tokens_grant; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX refresh_tokens_grant ON public.refresh_tokens USING btree (tenant_id, application_id, resource_application_id);


--
-- Name: refresh_tokens_session; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX refresh_tokens_session ON public.refresh_tokens USING btree (tenant_id, session_id);


--
-- Name: retired_tenant_slugs_tenant_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX retired_tenant_slugs_tenant_idx ON public.retired_tenant_slugs USING btree (tenant_id);


--
-- Name: session_clients_application; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX session_clients_application ON public.session_clients USING btree (tenant_id, application_id);


--
-- Name: sessions_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX sessions_expires ON public.sessions USING btree (expires_at);


--
-- Name: sessions_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX sessions_user ON public.sessions USING btree (tenant_id, user_id);


--
-- Name: signing_keys_one_active; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX signing_keys_one_active ON public.signing_keys USING btree (tenant_id, alg) WHERE (status = 'active'::text);


--
-- Name: signing_keys_one_next; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX signing_keys_one_next ON public.signing_keys USING btree (tenant_id, alg) WHERE (status = 'next'::text);


--
-- Name: signing_keys_tenant_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX signing_keys_tenant_status ON public.signing_keys USING btree (tenant_id, status);


--
-- Name: telegram_link_codes_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX telegram_link_codes_expires ON public.telegram_link_codes USING btree (expires_at);


--
-- Name: telegram_link_codes_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX telegram_link_codes_user ON public.telegram_link_codes USING btree (tenant_id, user_id);


--
-- Name: telegram_links_chat; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX telegram_links_chat ON public.telegram_links USING btree (chat_id);


--
-- Name: telegram_otps_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX telegram_otps_expires ON public.telegram_otps USING btree (expires_at);


--
-- Name: telegram_otps_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX telegram_otps_user ON public.telegram_otps USING btree (tenant_id, user_id);


--
-- Name: tenants_single_system; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX tenants_single_system ON public.tenants USING btree (is_system) WHERE is_system;


--
-- Name: user_recovery_codes_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX user_recovery_codes_user ON public.user_recovery_codes USING btree (tenant_id, user_id);


--
-- Name: users_tenant_email; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX users_tenant_email ON public.users USING btree (tenant_id, lower(email));


--
-- Name: users_tenant_webauthn_handle; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX users_tenant_webauthn_handle ON public.users USING btree (tenant_id, webauthn_handle);


--
-- Name: webauthn_challenges_expires; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX webauthn_challenges_expires ON public.webauthn_challenges USING btree (expires_at);


--
-- Name: webauthn_challenges_tx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX webauthn_challenges_tx ON public.webauthn_challenges USING btree (tx_id);


--
-- Name: webauthn_challenges_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX webauthn_challenges_user ON public.webauthn_challenges USING btree (tenant_id, user_id, purpose);


--
-- Name: webauthn_credentials_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX webauthn_credentials_user ON public.webauthn_credentials USING btree (tenant_id, user_id);


--
-- Name: retired_tenant_slugs retired_tenant_slugs_guard; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER retired_tenant_slugs_guard BEFORE INSERT OR DELETE OR UPDATE ON public.retired_tenant_slugs FOR EACH ROW EXECUTE FUNCTION public.retired_tenant_slugs_guard();


--
-- Name: retired_tenant_slugs retired_tenant_slugs_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER retired_tenant_slugs_no_truncate BEFORE TRUNCATE ON public.retired_tenant_slugs FOR EACH STATEMENT EXECUTE FUNCTION public.retired_tenant_slugs_guard();


--
-- Name: app_required_permissions app_required_permissions_resource_application_id_app_role__fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_required_permissions
    ADD CONSTRAINT app_required_permissions_resource_application_id_app_role__fkey FOREIGN KEY (resource_application_id, app_role_id) REFERENCES public.app_roles(application_id, id) ON DELETE CASCADE;


--
-- Name: app_required_permissions app_required_permissions_resource_application_id_scope_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_required_permissions
    ADD CONSTRAINT app_required_permissions_resource_application_id_scope_id_fkey FOREIGN KEY (resource_application_id, scope_id) REFERENCES public.app_scopes(application_id, id) ON DELETE CASCADE;


--
-- Name: app_required_permissions app_required_permissions_tenant_id_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_required_permissions
    ADD CONSTRAINT app_required_permissions_tenant_id_application_id_fkey FOREIGN KEY (tenant_id, application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: app_required_permissions app_required_permissions_tenant_id_resource_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_required_permissions
    ADD CONSTRAINT app_required_permissions_tenant_id_resource_application_id_fkey FOREIGN KEY (tenant_id, resource_application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: app_role_assignments app_role_assignments_resource_application_id_app_role_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_role_assignments
    ADD CONSTRAINT app_role_assignments_resource_application_id_app_role_id_fkey FOREIGN KEY (resource_application_id, app_role_id) REFERENCES public.app_roles(application_id, id) ON DELETE CASCADE;


--
-- Name: app_role_assignments app_role_assignments_tenant_id_client_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_role_assignments
    ADD CONSTRAINT app_role_assignments_tenant_id_client_application_id_fkey FOREIGN KEY (tenant_id, client_application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: app_role_assignments app_role_assignments_tenant_id_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_role_assignments
    ADD CONSTRAINT app_role_assignments_tenant_id_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: app_role_assignments app_role_assignments_tenant_id_resource_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_role_assignments
    ADD CONSTRAINT app_role_assignments_tenant_id_resource_application_id_fkey FOREIGN KEY (tenant_id, resource_application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: app_role_assignments app_role_assignments_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_role_assignments
    ADD CONSTRAINT app_role_assignments_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: app_roles app_roles_tenant_id_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_roles
    ADD CONSTRAINT app_roles_tenant_id_application_id_fkey FOREIGN KEY (tenant_id, application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: app_scopes app_scopes_tenant_id_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.app_scopes
    ADD CONSTRAINT app_scopes_tenant_id_application_id_fkey FOREIGN KEY (tenant_id, application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: applications applications_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.applications
    ADD CONSTRAINT applications_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: audit_events audit_events_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_events
    ADD CONSTRAINT audit_events_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: authorization_codes authorization_codes_tenant_id_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.authorization_codes
    ADD CONSTRAINT authorization_codes_tenant_id_application_id_fkey FOREIGN KEY (tenant_id, application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: authorization_codes authorization_codes_tenant_id_resource_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.authorization_codes
    ADD CONSTRAINT authorization_codes_tenant_id_resource_application_id_fkey FOREIGN KEY (tenant_id, resource_application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: authorization_codes authorization_codes_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.authorization_codes
    ADD CONSTRAINT authorization_codes_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: client_secrets client_secrets_tenant_id_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.client_secrets
    ADD CONSTRAINT client_secrets_tenant_id_application_id_fkey FOREIGN KEY (tenant_id, application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: consent_grants consent_grants_tenant_id_client_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.consent_grants
    ADD CONSTRAINT consent_grants_tenant_id_client_application_id_fkey FOREIGN KEY (tenant_id, client_application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: consent_grants consent_grants_tenant_id_resource_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.consent_grants
    ADD CONSTRAINT consent_grants_tenant_id_resource_application_id_fkey FOREIGN KEY (tenant_id, resource_application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: consent_grants consent_grants_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.consent_grants
    ADD CONSTRAINT consent_grants_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: device_authorizations device_authorizations_approved_session_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_authorizations
    ADD CONSTRAINT device_authorizations_approved_session_fkey FOREIGN KEY (tenant_id, approved_session_id) REFERENCES public.sessions(tenant_id, id) ON DELETE SET NULL (approved_session_id);


--
-- Name: device_authorizations device_authorizations_tenant_id_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_authorizations
    ADD CONSTRAINT device_authorizations_tenant_id_application_id_fkey FOREIGN KEY (tenant_id, application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: device_authorizations device_authorizations_tenant_id_resource_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_authorizations
    ADD CONSTRAINT device_authorizations_tenant_id_resource_application_id_fkey FOREIGN KEY (tenant_id, resource_application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: device_authorizations device_authorizations_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_authorizations
    ADD CONSTRAINT device_authorizations_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: directory_role_assignments directory_role_assignments_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.directory_role_assignments
    ADD CONSTRAINT directory_role_assignments_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: email_tokens email_tokens_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.email_tokens
    ADD CONSTRAINT email_tokens_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: federation_states federation_states_tenant_id_idp_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.federation_states
    ADD CONSTRAINT federation_states_tenant_id_idp_id_fkey FOREIGN KEY (tenant_id, idp_id) REFERENCES public.identity_providers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: federation_states federation_states_tenant_id_tx_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.federation_states
    ADD CONSTRAINT federation_states_tenant_id_tx_id_fkey FOREIGN KEY (tenant_id, tx_id) REFERENCES public.login_transactions(tenant_id, id) ON DELETE CASCADE;


--
-- Name: federation_states federation_states_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.federation_states
    ADD CONSTRAINT federation_states_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: group_members group_members_idp_fk; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_members
    ADD CONSTRAINT group_members_idp_fk FOREIGN KEY (tenant_id, idp_id) REFERENCES public.identity_providers(tenant_id, id) ON DELETE SET NULL (idp_id);


--
-- Name: group_members group_members_tenant_id_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_members
    ADD CONSTRAINT group_members_tenant_id_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: group_members group_members_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_members
    ADD CONSTRAINT group_members_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: group_nestings group_nestings_tenant_id_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_nestings
    ADD CONSTRAINT group_nestings_tenant_id_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: group_nestings group_nestings_tenant_id_member_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.group_nestings
    ADD CONSTRAINT group_nestings_tenant_id_member_group_id_fkey FOREIGN KEY (tenant_id, member_group_id) REFERENCES public.groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: groups groups_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.groups
    ADD CONSTRAINT groups_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: identity_providers identity_providers_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identity_providers
    ADD CONSTRAINT identity_providers_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: idp_group_mappings idp_group_mappings_tenant_id_group_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_group_mappings
    ADD CONSTRAINT idp_group_mappings_tenant_id_group_id_fkey FOREIGN KEY (tenant_id, group_id) REFERENCES public.groups(tenant_id, id) ON DELETE CASCADE;


--
-- Name: idp_group_mappings idp_group_mappings_tenant_id_idp_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.idp_group_mappings
    ADD CONSTRAINT idp_group_mappings_tenant_id_idp_id_fkey FOREIGN KEY (tenant_id, idp_id) REFERENCES public.identity_providers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: known_devices known_devices_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.known_devices
    ADD CONSTRAINT known_devices_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: login_transactions login_transactions_tenant_id_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.login_transactions
    ADD CONSTRAINT login_transactions_tenant_id_application_id_fkey FOREIGN KEY (tenant_id, application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: login_transactions login_transactions_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.login_transactions
    ADD CONSTRAINT login_transactions_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: notification_prefs notification_prefs_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notification_prefs
    ADD CONSTRAINT notification_prefs_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: opaque_access_tokens opaque_access_tokens_tenant_id_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.opaque_access_tokens
    ADD CONSTRAINT opaque_access_tokens_tenant_id_application_id_fkey FOREIGN KEY (tenant_id, application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: opaque_access_tokens opaque_access_tokens_tenant_id_resource_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.opaque_access_tokens
    ADD CONSTRAINT opaque_access_tokens_tenant_id_resource_application_id_fkey FOREIGN KEY (tenant_id, resource_application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: opaque_access_tokens opaque_access_tokens_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.opaque_access_tokens
    ADD CONSTRAINT opaque_access_tokens_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: outbox outbox_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.outbox
    ADD CONSTRAINT outbox_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: rate_limit_buckets rate_limit_buckets_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.rate_limit_buckets
    ADD CONSTRAINT rate_limit_buckets_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: refresh_tokens refresh_tokens_tenant_id_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.refresh_tokens
    ADD CONSTRAINT refresh_tokens_tenant_id_application_id_fkey FOREIGN KEY (tenant_id, application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: refresh_tokens refresh_tokens_tenant_id_resource_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.refresh_tokens
    ADD CONSTRAINT refresh_tokens_tenant_id_resource_application_id_fkey FOREIGN KEY (tenant_id, resource_application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: refresh_tokens refresh_tokens_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.refresh_tokens
    ADD CONSTRAINT refresh_tokens_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: retired_tenant_slugs retired_tenant_slugs_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.retired_tenant_slugs
    ADD CONSTRAINT retired_tenant_slugs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id);


--
-- Name: session_clients session_clients_tenant_id_application_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.session_clients
    ADD CONSTRAINT session_clients_tenant_id_application_id_fkey FOREIGN KEY (tenant_id, application_id) REFERENCES public.applications(tenant_id, id) ON DELETE CASCADE;


--
-- Name: session_clients session_clients_tenant_id_session_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.session_clients
    ADD CONSTRAINT session_clients_tenant_id_session_id_fkey FOREIGN KEY (tenant_id, session_id) REFERENCES public.sessions(tenant_id, id) ON DELETE CASCADE;


--
-- Name: sessions sessions_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT sessions_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: signing_keys signing_keys_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signing_keys
    ADD CONSTRAINT signing_keys_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: telegram_link_codes telegram_link_codes_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.telegram_link_codes
    ADD CONSTRAINT telegram_link_codes_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: telegram_links telegram_links_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.telegram_links
    ADD CONSTRAINT telegram_links_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: telegram_otps telegram_otps_tenant_id_tx_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.telegram_otps
    ADD CONSTRAINT telegram_otps_tenant_id_tx_id_fkey FOREIGN KEY (tenant_id, tx_id) REFERENCES public.login_transactions(tenant_id, id) ON DELETE CASCADE;


--
-- Name: telegram_otps telegram_otps_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.telegram_otps
    ADD CONSTRAINT telegram_otps_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: user_identities user_identities_tenant_id_idp_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_identities
    ADD CONSTRAINT user_identities_tenant_id_idp_id_fkey FOREIGN KEY (tenant_id, idp_id) REFERENCES public.identity_providers(tenant_id, id) ON DELETE CASCADE;


--
-- Name: user_identities user_identities_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_identities
    ADD CONSTRAINT user_identities_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: user_recovery_codes user_recovery_codes_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_recovery_codes
    ADD CONSTRAINT user_recovery_codes_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: user_totp user_totp_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_totp
    ADD CONSTRAINT user_totp_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: users users_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: webauthn_challenges webauthn_challenges_tenant_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webauthn_challenges
    ADD CONSTRAINT webauthn_challenges_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE;


--
-- Name: webauthn_challenges webauthn_challenges_tenant_id_tx_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webauthn_challenges
    ADD CONSTRAINT webauthn_challenges_tenant_id_tx_id_fkey FOREIGN KEY (tenant_id, tx_id) REFERENCES public.login_transactions(tenant_id, id) ON DELETE CASCADE;


--
-- Name: webauthn_challenges webauthn_challenges_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webauthn_challenges
    ADD CONSTRAINT webauthn_challenges_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- Name: webauthn_credentials webauthn_credentials_tenant_id_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webauthn_credentials
    ADD CONSTRAINT webauthn_credentials_tenant_id_user_id_fkey FOREIGN KEY (tenant_id, user_id) REFERENCES public.users(tenant_id, id) ON DELETE CASCADE;


--
-- PostgreSQL database dump complete
--


--
-- PostgreSQL database dump
--


-- Dumped from database version 18.7
-- Dumped by pg_dump version 18.7

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SET search_path = public;
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Data for Name: tenants; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.tenants (id, slug, display_name, is_system, disabled, audit_retention_days, created_at, updated_at, mfa_policy, logout_revokes_refresh_tokens, allow_non_expiring_secrets) VALUES ('01900000-0000-7000-8000-000000000001', 'login', 'System', true, false, 90, '2026-11-01 11:00:00+01', '2026-11-01 11:00:00+01', 'optional', true, false);
INSERT INTO public.tenants (id, slug, display_name, is_system, disabled, audit_retention_days, created_at, updated_at, mfa_policy, logout_revokes_refresh_tokens, allow_non_expiring_secrets) VALUES ('01900000-0000-7000-8000-000000000002', 'fabrikam', 'Fabrikam Ltd', false, false, 90, '2026-11-02 11:00:00+01', '2026-11-02 11:00:00+01', 'required', true, true);


--
-- Data for Name: applications; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.applications (id, tenant_id, client_id, display_name, client_type, builtin, redirect_uris, post_logout_redirect_uris, identifier_uri, access_token_format, signing_alg, access_token_ttl_secs, refresh_token_ttl_secs, created_at, updated_at, web_origins, groups_claim_format, device_code_enabled, mfa_policy, assignment_required, backchannel_logout_uri, backchannel_logout_session_required, id_token_groups, managed, id_token_roles, pkce_required, allow_localhost_redirect) VALUES ('01900000-0000-7000-8000-000000000401', '01900000-0000-7000-8000-000000000002', 'web', 'Web', 'confidential', false, '{https://web.example/cb,https://web.example/Second/cb,http://127.0.0.1/cb}', '{https://web.example/bye}', NULL, 'jwt', 'RS256', 3600, 1209600, '2026-11-05 11:00:00+01', '2026-11-05 11:00:00+01', '{https://web.example,https://other.example:8443}', 'id', false, 'inherit', false, NULL, false, 'none', false, 'none', true, false);
INSERT INTO public.applications (id, tenant_id, client_id, display_name, client_type, builtin, redirect_uris, post_logout_redirect_uris, identifier_uri, access_token_format, signing_alg, access_token_ttl_secs, refresh_token_ttl_secs, created_at, updated_at, web_origins, groups_claim_format, device_code_enabled, mfa_policy, assignment_required, backchannel_logout_uri, backchannel_logout_session_required, id_token_groups, managed, id_token_roles, pkce_required, allow_localhost_redirect) VALUES ('01900000-0000-7000-8000-000000000402', '01900000-0000-7000-8000-000000000002', 'orders', 'Orders API', 'confidential', false, '{}', '{}', 'api://orders', 'jwt', 'RS256', 3600, 1209600, '2026-11-05 11:01:00+01', '2026-11-05 11:01:00+01', '{}', 'id', false, 'inherit', false, NULL, false, 'none', false, 'none', true, false);


--
-- Data for Name: app_roles; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.app_roles (id, tenant_id, application_id, value, display_name, description, allowed_member_types, created_at, managed) VALUES ('01900000-0000-7000-8000-000000000431', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000402', 'Orders.Admin', 'Orders admin', '', '{user,application}', '2026-11-05 11:05:00+01', false);
INSERT INTO public.app_roles (id, tenant_id, application_id, value, display_name, description, allowed_member_types, created_at, managed) VALUES ('01900000-0000-7000-8000-000000000432', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000402', 'Orders.Sync', 'Sync', '', '{application}', '2026-11-05 11:06:00+01', false);


--
-- Data for Name: app_scopes; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.app_scopes (id, tenant_id, application_id, value, description, admin_consent_required, created_at, managed) VALUES ('01900000-0000-7000-8000-000000000421', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000402', 'Orders.Read', 'read orders', false, '2026-11-05 11:03:00+01', false);
INSERT INTO public.app_scopes (id, tenant_id, application_id, value, description, admin_consent_required, created_at, managed) VALUES ('01900000-0000-7000-8000-000000000422', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000402', 'Orders.Write', '', false, '2026-11-05 11:04:00+01', false);


--
-- Data for Name: app_required_permissions; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.app_required_permissions (id, tenant_id, application_id, resource_application_id, scope_id, app_role_id, created_at, managed) VALUES ('01900000-0000-7000-8000-000000000441', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000401', '01900000-0000-7000-8000-000000000402', '01900000-0000-7000-8000-000000000421', NULL, '2026-11-05 11:07:00+01', false);
INSERT INTO public.app_required_permissions (id, tenant_id, application_id, resource_application_id, scope_id, app_role_id, created_at, managed) VALUES ('01900000-0000-7000-8000-000000000442', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000401', '01900000-0000-7000-8000-000000000402', NULL, '01900000-0000-7000-8000-000000000432', '2026-11-05 11:08:00+01', false);


--
-- Data for Name: groups; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.groups (id, tenant_id, display_name, description, created_at, updated_at, managed) VALUES ('01900000-0000-7000-8000-000000000301', '01900000-0000-7000-8000-000000000002', 'Platform Engineers', 'builds things', '2026-11-04 11:00:00+01', '2026-11-04 11:00:00+01', false);
INSERT INTO public.groups (id, tenant_id, display_name, description, created_at, updated_at, managed) VALUES ('01900000-0000-7000-8000-000000000302', '01900000-0000-7000-8000-000000000002', 'ÚČETNÍ Oddělení', NULL, '2026-11-04 11:01:00+01', '2026-11-04 11:01:00+01', true);


--
-- Data for Name: users; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.users (id, tenant_id, user_type, email, email_verified, display_name, password_hash, must_change_password, disabled, created_at, updated_at, first_device_at, webauthn_handle, managed) VALUES ('01900000-0000-7000-8000-000000000101', '01900000-0000-7000-8000-000000000002', 'member', 'Ann.Smith@Example.COM', true, 'Ann Smith', '$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA', false, false, '2026-11-02 12:00:00+01', '2026-11-02 12:00:00+01', NULL, '\xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1', false);
INSERT INTO public.users (id, tenant_id, user_type, email, email_verified, display_name, password_hash, must_change_password, disabled, created_at, updated_at, first_device_at, webauthn_handle, managed) VALUES ('01900000-0000-7000-8000-000000000102', '01900000-0000-7000-8000-000000000002', 'member', 'bob@example.com', false, 'Bob Účetní', NULL, false, false, '2026-11-02 12:01:00+01', '2026-11-02 12:01:00+01', NULL, NULL, true);
INSERT INTO public.users (id, tenant_id, user_type, email, email_verified, display_name, password_hash, must_change_password, disabled, created_at, updated_at, first_device_at, webauthn_handle, managed) VALUES ('01900000-0000-7000-8000-000000000103', '01900000-0000-7000-8000-000000000001', 'member', 'Admin@Login.Example', true, 'Admin', NULL, false, false, '2026-11-01 12:00:00+01', '2026-11-01 12:00:00+01', NULL, NULL, false);


--
-- Data for Name: app_role_assignments; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.app_role_assignments (id, tenant_id, resource_application_id, app_role_id, user_id, group_id, client_application_id, created_at, managed) VALUES ('01900000-0000-7000-8000-000000000451', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000402', '01900000-0000-7000-8000-000000000431', '01900000-0000-7000-8000-000000000101', NULL, NULL, '2026-11-05 11:09:00+01', false);
INSERT INTO public.app_role_assignments (id, tenant_id, resource_application_id, app_role_id, user_id, group_id, client_application_id, created_at, managed) VALUES ('01900000-0000-7000-8000-000000000452', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000402', '01900000-0000-7000-8000-000000000431', NULL, '01900000-0000-7000-8000-000000000301', NULL, '2026-11-05 11:10:00+01', false);
INSERT INTO public.app_role_assignments (id, tenant_id, resource_application_id, app_role_id, user_id, group_id, client_application_id, created_at, managed) VALUES ('01900000-0000-7000-8000-000000000453', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000402', '01900000-0000-7000-8000-000000000432', NULL, NULL, '01900000-0000-7000-8000-000000000401', '2026-11-05 11:11:00+01', false);


--
-- Data for Name: audit_events; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.audit_events (id, tenant_id, at, actor_type, actor_id, event_type, target_type, target_id, outcome, ip, details) VALUES ('01900000-0000-7000-8000-000000000701', '01900000-0000-7000-8000-000000000002', '2026-12-01 11:00:00+01', 'user', '01900000-0000-7000-8000-000000000101', 'user.sign_in', 'user', '01900000-0000-7000-8000-000000000101', 'success', '192.0.2.1', '{"amr": ["pwd", "otp"]}');
INSERT INTO public.audit_events (id, tenant_id, at, actor_type, actor_id, event_type, target_type, target_id, outcome, ip, details) VALUES ('01900000-0000-7000-8000-000000000702', '01900000-0000-7000-8000-000000000001', '2026-11-20 11:00:00+01', 'system', NULL, 'tenant.rename', 'tenant', '01900000-0000-7000-8000-000000000001', 'success', NULL, '{"to": "login", "from": "system"}');


--
-- Data for Name: authorization_codes; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.authorization_codes (id, tenant_id, code_hash, application_id, user_id, session_id, redirect_uri, scopes, resource_application_id, nonce, code_challenge, amr, auth_time, created_at, expires_at, consumed_at) VALUES ('01900000-0000-7000-8000-000000000621', '01900000-0000-7000-8000-000000000002', '\xe5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5', '01900000-0000-7000-8000-000000000401', '01900000-0000-7000-8000-000000000101', '01900000-0000-7000-8000-000000000601', 'https://web.example/cb', '{openid,offline_access,Orders.Read}', '01900000-0000-7000-8000-000000000402', 'n0nce', 'challenge', '{pwd,otp,mfa}', '2026-12-01 11:00:00+01', '2026-12-01 11:00:00+01', '2026-12-01 11:01:00+01', NULL);


--
-- Data for Name: client_secrets; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.client_secrets (id, tenant_id, application_id, secret_hash, hint, description, expires_at, created_at, expiry_notified_at, managed) VALUES ('01900000-0000-7000-8000-000000000411', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000401', '\xb2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2', 'abc', NULL, '2027-01-01 01:00:00+01', '2026-11-05 11:02:00+01', NULL, false);


--
-- Data for Name: consent_grants; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.consent_grants (id, tenant_id, client_application_id, resource_application_id, user_id, scopes, created_at, updated_at, managed) VALUES ('01900000-0000-7000-8000-000000000461', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000401', '01900000-0000-7000-8000-000000000402', NULL, '{Orders.Read,offline_access}', '2026-11-05 12:00:00+01', '2026-11-05 12:00:00+01', false);
INSERT INTO public.consent_grants (id, tenant_id, client_application_id, resource_application_id, user_id, scopes, created_at, updated_at, managed) VALUES ('01900000-0000-7000-8000-000000000462', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000401', '01900000-0000-7000-8000-000000000402', '01900000-0000-7000-8000-000000000101', '{openid,Orders.Write,Orders.Read}', '2026-11-05 12:01:00+01', '2026-11-05 12:01:00+01', false);


--
-- Data for Name: sessions; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.sessions (id, tenant_id, user_id, token_hash, amr, auth_time, ip, user_agent, created_at, expires_at) VALUES ('01900000-0000-7000-8000-000000000601', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000101', '\xc3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3', '{pwd,otp,mfa}', '2026-12-01 11:00:00+01', '192.0.2.1', NULL, '2026-12-01 11:00:00+01', '2026-12-02 11:00:00+01');


--
-- Data for Name: device_authorizations; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.device_authorizations (id, tenant_id, application_id, device_code_hash, user_code_hash, scopes, resource_application_id, status, user_id, amr, auth_time, interval_secs, last_polled_at, created_at, expires_at, decided_at, consumed_at, approved_session_id) VALUES ('01900000-0000-7000-8000-000000000a01', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000401', '\x7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e', '\x8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f8f', '{openid,offline_access,Orders.Read}', '01900000-0000-7000-8000-000000000402', 'approved', '01900000-0000-7000-8000-000000000101', '{pwd,otp,mfa}', '2026-12-01 11:00:00+01', 5, NULL, '2026-12-01 11:00:00+01', '2026-12-01 11:15:00+01', '2026-12-01 11:02:00+01', NULL, '01900000-0000-7000-8000-000000000601');
INSERT INTO public.device_authorizations (id, tenant_id, application_id, device_code_hash, user_code_hash, scopes, resource_application_id, status, user_id, amr, auth_time, interval_secs, last_polled_at, created_at, expires_at, decided_at, consumed_at, approved_session_id) VALUES ('01900000-0000-7000-8000-000000000a02', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000401', '\x9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f', '\xafafafafafafafafafafafafafafafafafafafafafafafafafafafafafafafaf', '{openid}', NULL, 'pending', NULL, '{}', NULL, 5, NULL, '2026-12-01 11:00:00+01', '2026-12-01 11:15:00+01', NULL, NULL, NULL);


--
-- Data for Name: directory_role_assignments; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.directory_role_assignments (id, tenant_id, user_id, role, created_at, managed) VALUES ('01900000-0000-7000-8000-000000000311', '01900000-0000-7000-8000-000000000001', '01900000-0000-7000-8000-000000000103', 'GlobalAdmin', '2026-11-01 12:00:00+01', false);


--
-- Data for Name: email_tokens; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.email_tokens (id, tenant_id, user_id, token_hash, purpose, email, new_email, expires_at, consumed_at, created_at) VALUES ('01900000-0000-7000-8000-000000000721', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000102', '\x2929292929292929292929292929292929292929292929292929292929292929', 'change', 'bob@example.com', 'Robert@Example.com', '2026-12-02 11:00:00+01', NULL, '2026-12-01 11:00:00+01');


--
-- Data for Name: identity_providers; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.identity_providers (id, tenant_id, name, kind, enabled, visible, issuer, discovery_url, client_id, client_secret_sealed, client_auth, scopes, policy, trust_upstream_mfa, mfa_acr, email_domains, generation, created_at, updated_at, hosted_domain, allowed_tenants, trust_upstream_email, managed) VALUES ('01900000-0000-7000-8000-000000000201', '01900000-0000-7000-8000-000000000002', 'Entra', 'entra', true, true, 'https://login.microsoftonline.com/{tenantid}/v2.0', NULL, 'entra-client', NULL, 'post', '{openid,email,profile,offline_access}', 'jit', false, NULL, '{fabrikam.example,Contoso.Example}', 1, '2026-11-03 11:00:00+01', '2026-11-03 11:00:00+01', NULL, '{72f988bf-86f1-41af-91ab-2d7cd011db47,9188040d-6c67-4c5b-b112-36a304b66dad}', false, false);
INSERT INTO public.identity_providers (id, tenant_id, name, kind, enabled, visible, issuer, discovery_url, client_id, client_secret_sealed, client_auth, scopes, policy, trust_upstream_mfa, mfa_acr, email_domains, generation, created_at, updated_at, hosted_domain, allowed_tenants, trust_upstream_email, managed) VALUES ('01900000-0000-7000-8000-000000000202', '01900000-0000-7000-8000-000000000002', 'Google', 'google', true, true, 'https://accounts.google.com', NULL, 'g-client', NULL, 'post', '{openid,email,profile}', 'link_only', false, NULL, '{}', 1, '2026-11-03 11:01:00+01', '2026-11-03 11:01:00+01', 'fabrikam.example', '{}', false, false);


--
-- Data for Name: login_transactions; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.login_transactions (id, tenant_id, application_id, params, stage, user_id, amr, auth_time, session_id, binding_hash, created_at, expires_at, pending_identity, federated, step_up) VALUES ('01900000-0000-7000-8000-000000000611', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000401', '{"scope": "openid Orders.Read", "client_id": "web"}', 'mfa', '01900000-0000-7000-8000-000000000101', '{pwd}', NULL, NULL, '\xd4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4', '2026-12-01 11:00:00+01', '2026-12-01 11:15:00+01', NULL, '{"idp_id": "01900000-0000-7000-8000-000000000201", "generation": 1}', false);


--
-- Data for Name: federation_states; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.federation_states (id, tenant_id, tx_id, idp_id, state_hash, binding_hash, nonce, pkce_verifier_sealed, idp_generation, purpose, user_id, session_id, created_at, expires_at) VALUES ('01900000-0000-7000-8000-000000000911', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000611', '01900000-0000-7000-8000-000000000201', '\x6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d6d', '\xd4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4', 'nonce-1', '\x0a0b', 1, 'login', NULL, NULL, '2026-12-01 11:00:00+01', '2026-12-01 11:10:00+01');


--
-- Data for Name: group_members; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.group_members (tenant_id, group_id, user_id, created_at, manual, idp_id, managed) VALUES ('01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000301', '01900000-0000-7000-8000-000000000101', '2026-11-04 12:00:00+01', true, NULL, false);
INSERT INTO public.group_members (tenant_id, group_id, user_id, created_at, manual, idp_id, managed) VALUES ('01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000301', '01900000-0000-7000-8000-000000000102', '2026-11-04 12:01:00+01', false, '01900000-0000-7000-8000-000000000201', false);
INSERT INTO public.group_members (tenant_id, group_id, user_id, created_at, manual, idp_id, managed) VALUES ('01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000302', '01900000-0000-7000-8000-000000000101', '2026-11-04 12:02:00+01', true, '01900000-0000-7000-8000-000000000201', false);


--
-- Data for Name: group_nestings; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.group_nestings (tenant_id, group_id, member_group_id, managed, created_at) VALUES ('01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000301', '01900000-0000-7000-8000-000000000302', false, '2026-11-04 13:00:00+01');


--
-- Data for Name: idp_group_mappings; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.idp_group_mappings (id, tenant_id, idp_id, claim, value, group_id, created_at) VALUES ('01900000-0000-7000-8000-000000000921', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000201', 'groups', 'Platform-Engineers', '01900000-0000-7000-8000-000000000301', '2026-11-12 11:00:00+01');


--
-- Data for Name: known_devices; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.known_devices (id, tenant_id, user_id, device_hash, user_agent, first_seen, last_seen, expires_at) VALUES ('01900000-0000-7000-8000-000000000731', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000101', '\x3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a', 'Firefox', '2026-12-01 11:00:00+01', '2026-12-01 11:00:00+01', '2027-03-01 11:00:00+01');


--
-- Data for Name: notification_prefs; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.notification_prefs (tenant_id, user_id, event, email, telegram, updated_at) VALUES ('01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000101', 'identity_linked', false, true, '2026-12-01 11:00:00+01');


--
-- Data for Name: opaque_access_tokens; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.opaque_access_tokens (id, tenant_id, token_hash, application_id, resource_application_id, user_id, authorization_code_id, family_id, claims, created_at, expires_at, revoked_at) VALUES ('01900000-0000-7000-8000-000000000641', '01900000-0000-7000-8000-000000000002', '\x0707070707070707070707070707070707070707070707070707070707070707', '01900000-0000-7000-8000-000000000401', '01900000-0000-7000-8000-000000000402', '01900000-0000-7000-8000-000000000101', NULL, '01900000-0000-7000-8000-000000000632', '{"scp": "Orders.Read", "sub": "x"}', '2026-12-01 11:00:30+01', '2026-12-01 12:00:30+01', NULL);


--
-- Data for Name: outbox; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.outbox (id, tenant_id, channel, recipient, kind, subject, body_enc, attempts, next_attempt_at, last_error, sent_at, dead_at, created_at, expires_at) VALUES ('01900000-0000-7000-8000-000000000711', '01900000-0000-7000-8000-000000000002', 'email', 'bob@example.com', 'verify', 'Verify your address', '\x0102', 0, '2026-12-01 11:00:00+01', NULL, NULL, NULL, '2026-12-01 11:00:00+01', '2026-12-02 11:00:00+01');


--
-- Data for Name: rate_limit_buckets; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.rate_limit_buckets (tenant_id, key_hash, window_start, count, expires_at) VALUES ('01900000-0000-7000-8000-000000000002', '\x1818181818181818181818181818181818181818181818181818181818181818', '2026-12-01 11:00:00+01', 3, '2026-12-01 11:15:00+01');


--
-- Data for Name: refresh_tokens; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.refresh_tokens (id, tenant_id, token_hash, family_id, application_id, user_id, session_id, authorization_code_id, scopes, resource_application_id, amr, auth_time, created_at, expires_at, rotated_at, revoked_at) VALUES ('01900000-0000-7000-8000-000000000631', '01900000-0000-7000-8000-000000000002', '\xf6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6', '01900000-0000-7000-8000-000000000632', '01900000-0000-7000-8000-000000000401', '01900000-0000-7000-8000-000000000101', '01900000-0000-7000-8000-000000000601', '01900000-0000-7000-8000-000000000621', '{openid,offline_access,Orders.Read}', '01900000-0000-7000-8000-000000000402', '{pwd,otp,mfa}', '2026-12-01 11:00:00+01', '2026-12-01 11:00:30+01', '2026-12-15 11:00:00+01', NULL, NULL);


--
-- Data for Name: retired_tenant_slugs; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.retired_tenant_slugs (slug, tenant_id, retired_at) VALUES ('system', '01900000-0000-7000-8000-000000000001', '2026-11-20 11:00:00+01');


--
-- Data for Name: seaql_migrations; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261013_000001_directory', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261013_000002_applications', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261013_000003_signing_keys', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261013_000004_oidc', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261013_000005_audit', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261014_000006_email', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261014_000007_webauthn', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261014_000008_telegram', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261018_000009_federation', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261121_000010_web_origins', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261121_000011_group_names', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261121_000012_device_code', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261122_000013_mfa_policy', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261122_000014_idp_group_mappings', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261122_000015_idp_presets', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261122_000016_assignment_required', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261122_000017_backchannel_logout', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261122_000018_id_token_groups', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261122_000019_device_approved_session', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261122_000020_secret_options', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261122_000021_retired_tenant_slugs', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261122_000022_provisioning', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261203_000023_id_token_roles', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261204_000024_managed_client_secrets', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261204_000025_pkce_required', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261204_000026_localhost_redirect', 1796375141);
INSERT INTO public.seaql_migrations (version, applied_at) VALUES ('m20261204_000027_group_nesting', 1796375141);


--
-- Data for Name: session_clients; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.session_clients (tenant_id, session_id, application_id, created_at) VALUES ('01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000601', '01900000-0000-7000-8000-000000000401', '2026-12-01 11:01:00+01');


--
-- Data for Name: signing_keys; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.signing_keys (id, tenant_id, kid, alg, status, private_key_enc, public_jwk, created_at, activated_at, retired_at, expires_at) VALUES ('01900000-0000-7000-8000-000000000501', '01900000-0000-7000-8000-000000000002', 'kid-retired', 'RS256', 'retired', '\x00ff', '{"kid": "kid-retired", "kty": "RSA"}', '2026-08-01 02:00:00+02', '2026-08-01 02:00:00+02', '2026-11-01 01:00:00+01', '2026-11-02 02:00:00+01');
INSERT INTO public.signing_keys (id, tenant_id, kid, alg, status, private_key_enc, public_jwk, created_at, activated_at, retired_at, expires_at) VALUES ('01900000-0000-7000-8000-000000000502', '01900000-0000-7000-8000-000000000002', 'kid-active', 'RS256', 'active', '\x00ff', '{"kid": "kid-active", "kty": "RSA"}', '2026-10-30 01:00:00+01', '2026-11-01 01:00:00+01', NULL, NULL);
INSERT INTO public.signing_keys (id, tenant_id, kid, alg, status, private_key_enc, public_jwk, created_at, activated_at, retired_at, expires_at) VALUES ('01900000-0000-7000-8000-000000000503', '01900000-0000-7000-8000-000000000002', 'kid-next', 'RS256', 'next', '\x00ff', '{"kid": "kid-next", "kty": "RSA"}', '2026-12-01 01:00:00+01', NULL, NULL, NULL);
INSERT INTO public.signing_keys (id, tenant_id, kid, alg, status, private_key_enc, public_jwk, created_at, activated_at, retired_at, expires_at) VALUES ('01900000-0000-7000-8000-000000000504', '01900000-0000-7000-8000-000000000002', 'kid-es', 'ES256', 'active', '\x00ff', '{"kid": "kid-es", "kty": "EC"}', '2026-11-01 01:00:00+01', '2026-11-01 01:00:00+01', NULL, NULL);


--
-- Data for Name: telegram_link_codes; Type: TABLE DATA; Schema: public; Owner: -
--



--
-- Data for Name: telegram_links; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.telegram_links (id, tenant_id, user_id, chat_id, username, linked_at) VALUES ('01900000-0000-7000-8000-000000000821', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000101', 123456789, 'ann_s', '2026-11-11 11:00:00+01');


--
-- Data for Name: telegram_otps; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.telegram_otps (id, tenant_id, tx_id, user_id, code_hash, attempts, sent_at, expires_at) VALUES ('01900000-0000-7000-8000-000000000822', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000611', '01900000-0000-7000-8000-000000000101', '\x5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c', 1, '2026-12-01 11:00:00+01', '2026-12-01 11:05:00+01');


--
-- Data for Name: user_identities; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.user_identities (id, tenant_id, user_id, idp_id, subject, email, linked_at, last_used_at) VALUES ('01900000-0000-7000-8000-000000000901', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000102', '01900000-0000-7000-8000-000000000201', 'AAAAsubject', 'bob@fabrikam.example', '2026-11-12 11:00:00+01', NULL);


--
-- Data for Name: user_recovery_codes; Type: TABLE DATA; Schema: public; Owner: -
--



--
-- Data for Name: user_totp; Type: TABLE DATA; Schema: public; Owner: -
--



--
-- Data for Name: webauthn_challenges; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.webauthn_challenges (id, tenant_id, challenge_hash, purpose, user_id, tx_id, created_at, expires_at) VALUES ('01900000-0000-7000-8000-000000000811', '01900000-0000-7000-8000-000000000002', '\x4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b', 'login', NULL, '01900000-0000-7000-8000-000000000611', '2026-12-01 11:00:00+01', '2026-12-01 11:05:00+01');


--
-- Data for Name: webauthn_credentials; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, alg, sign_count, rp_id, transports, aaguid, name, backup_eligible, backup_state, created_at, last_used_at) VALUES ('01900000-0000-7000-8000-000000000801', '01900000-0000-7000-8000-000000000002', '01900000-0000-7000-8000-000000000101', '\xc0ffee', '\xa501020326', -7, 42, 'fabrikam.oauth.example', '{usb,nfc,hybrid}', '00000000-0000-0000-0000-000000000000', 'YubiKey', true, true, '2026-11-10 11:00:00+01', NULL);


--
-- PostgreSQL database dump complete
--


