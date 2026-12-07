// Tenant shapes of docs/api/management.md (re-exported by `types.ts`).
import type { MfaPolicy } from './types'

export type TenantPlacement = 'subdomain' | 'apex' | 'apex_realm' | 'custom' | 'custom_realm'
/** What `POST /api/v1/tenants` accepts: `apex` only comes from the one-time `APEX_TENANT` adoption. */
export type CreatablePlacement = Exclude<TenantPlacement, 'apex'>

export interface Tenant {
  id: string
  slug: string
  /** `subdomain`, `apex`, `apex_realm`, …: where it is served; fixed at creation. */
  placement: TenantPlacement
  /** Browser origin of its host (`Config::tenant_origin`), shared by realm tenants on it. */
  origin: string
  /** Its base URL = OIDC issuer (`Config::tenant_base_url`); realm placements add `/realms/{slug}`. */
  base_url: string
  /** The custom host of a `custom` / `custom_realm` tenant, else `null`; fixed at creation. */
  host: string | null
  display_name: string
  is_system: boolean
  disabled: boolean
  audit_retention_days: number
  /** `required`: every sign-in is multi-factor (users without a factor enrol one). */
  mfa_policy: MfaPolicy
  /** RP-initiated logout also revokes the session's refresh tokens (default on). */
  logout_revokes_refresh_tokens: boolean
  /** App admins may create client secrets without an expiry (default off). */
  allow_non_expiring_secrets: boolean
  created_at: string
  updated_at: string
}
