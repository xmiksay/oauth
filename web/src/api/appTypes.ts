// Application shapes of docs/api/management.md (re-exported by `types.ts`).
import type { AppMfaPolicy } from './types'

export type ClientType = 'confidential' | 'public'
export type TokenFormat = 'jwt' | 'opaque'
export type SigningAlg = 'RS256' | 'ES256'
/** What the `groups` claim carries: in tokens for an app (as a resource), and in its own ID
 * tokens / userinfo. */
export type GroupsClaimFormat = 'id' | 'name'
/** Which groups an app's ID tokens and userinfo list (`assigned`: those holding one of its roles). */
export type IdTokenGroups = 'none' | 'all' | 'assigned'
/** Whether an app's ID tokens and userinfo list its own roles assigned to the user. */
export type IdTokenRoles = 'none' | 'assigned'

export interface Application {
  id: string
  client_id: string
  display_name: string
  client_type: ClientType
  builtin: boolean
  /** Created or adopted by `oauth apply`. */
  managed: boolean
  redirect_uris: string[]
  post_logout_redirect_uris: string[]
  /** Explicit CORS origins. */
  web_origins: string[]
  /** Read-only: web_origins plus, for public clients, the redirect URIs' origins. */
  effective_web_origins: string[]
  identifier_uri: string | null
  audience: string
  access_token_format: TokenFormat
  signing_alg: SigningAlg
  groups_claim_format: GroupsClaimFormat
  id_token_groups: IdTokenGroups
  id_token_roles: IdTokenRoles
  /** Only principals holding one of the app's roles get tokens to / for it. */
  assignment_required: boolean
  access_token_ttl_secs: number
  refresh_token_ttl_secs: number
  /** Opt-in to the device authorization grant (RFC 8628). */
  device_code_enabled: boolean
  /** Authorization requests must carry PKCE; `false` only for confidential clients. */
  pkce_required: boolean
  /** Plain-http `localhost` redirect URIs allowed (loopback rules); public clients only. */
  allow_localhost_redirect: boolean
  /** `required`: signing in to this app (as client or requested resource) needs MFA. */
  mfa_policy: AppMfaPolicy
  /** OIDC Back-Channel Logout: where signed logout tokens are POSTed. */
  backchannel_logout_uri: string | null
  backchannel_logout_session_required: boolean
  created_at: string
  updated_at: string
}

export interface ApplicationCreate {
  display_name: string
  client_id?: string
  client_type?: ClientType
  redirect_uris?: string[]
}

export type ApplicationPatch = Partial<
  Pick<
    Application,
    | 'display_name'
    | 'redirect_uris'
    | 'post_logout_redirect_uris'
    | 'web_origins'
    | 'identifier_uri'
    | 'access_token_format'
    | 'signing_alg'
    | 'groups_claim_format'
    | 'id_token_groups'
    | 'id_token_roles'
    | 'assignment_required'
    | 'access_token_ttl_secs'
    | 'refresh_token_ttl_secs'
    | 'device_code_enabled'
    | 'pkce_required'
    | 'allow_localhost_redirect'
    | 'mfa_policy'
    | 'backchannel_logout_uri'
    | 'backchannel_logout_session_required'
  >
>

export interface ClientSecret {
  id: string
  hint: string
  description: string | null
  /** `null` = never expires (only where the tenant allows it). */
  expires_at: string | null
  never_expires: boolean
  created_at: string
  /** Registered by `oauth apply` from `client_secret_env`: the next apply replaces or deletes it. */
  managed: boolean
}

/**
 * `POST …/secrets` body. `never_expires` excludes `expires_in_days`; `secret` is a
 * caller-supplied value (automation), which the response never echoes.
 */
export interface SecretCreate {
  description?: string
  expires_in_days?: number
  never_expires?: boolean
  secret?: string
}
