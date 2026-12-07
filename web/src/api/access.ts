// Role assignments, consents, audit log, tenant settings and tenants.
import { query } from './client'
import { authed, p, t } from './management'
import type { PasswordReset } from './directory'
import type {
  AdminUserDetail,
  AppRoleAssignment,
  AuditEvent,
  ConsentGrant,
  CreatablePlacement,
  PageQuery,
  Paged,
  PrincipalType,
  Tenant,
  User,
} from './types'

export const roleAssignments = {
  list: (
    q: PageQuery & {
      resource_application_id?: string
      app_role_id?: string
      principal_id?: string
    } = {},
  ) => t.get<Paged<AppRoleAssignment>>(`role-assignments${query({ ...q })}`),
  create: (body: { app_role_id: string; principal_type: PrincipalType; principal_id: string }) =>
    t.post<AppRoleAssignment>('role-assignments', body),
  remove: (id: string) => t.del(p`role-assignments/${id}`),
}

export interface ConsentResult {
  grant: ConsentGrant | null
  role_assignments: AppRoleAssignment[]
}

export const consents = {
  list: (
    q: PageQuery & {
      client_application_id?: string
      resource_application_id?: string
      user_id?: string
    } = {},
  ) => t.get<Paged<ConsentGrant>>(`consents${query({ ...q })}`),
  /** "Grant admin consent": without `scopes` / `app_roles` everything required is granted. */
  grant: (body: {
    client_application_id: string
    resource_application_id: string
    scopes?: string[]
    app_roles?: string[]
  }) => t.post<ConsentResult>('consents', body),
  revoke: (id: string) => t.del(p`consents/${id}`),
}

export interface AuditQuery extends PageQuery {
  event_type?: string
  actor_id?: string
  target_id?: string
  from?: string
  to?: string
}

export const auditEvents = {
  list: (q: AuditQuery = {}) => t.get<Paged<AuditEvent>>(`audit-events${query({ ...q })}`),
}

export type SettingsPatch = Partial<
  Pick<
    Tenant,
    | 'display_name'
    | 'audit_retention_days'
    | 'mfa_policy'
    | 'logout_revokes_refresh_tokens'
    | 'allow_non_expiring_secrets'
  >
>

export const settings = {
  get: () => t.get<Tenant>('settings'),
  update: (body: SettingsPatch) => t.patch<Tenant>('settings', body),
}

export interface CreatedTenant {
  tenant: Tenant
  admin: { id: string; email: string }
  one_time_password: string
}

const TENANTS = '/api/v1/tenants'

/** System-tenant endpoints (a system GlobalAdmin's token). */
export const tenants = {
  list: (q: PageQuery = {}) => authed<Paged<Tenant>>(`${TENANTS}${query({ ...q })}`),
  create: (body: {
    slug: string
    display_name: string
    admin_email: string
    admin_display_name?: string
    /** Default `subdomain`; fixed at creation. */
    placement?: CreatablePlacement
    /** Only (and required) with `custom` / `custom_realm`. */
    host?: string
  }) => authed<CreatedTenant>(TENANTS, { method: 'POST', body }),
  update: (
    slug: string,
    body: { display_name?: string; disabled?: boolean; audit_retention_days?: number },
  ) => authed<Tenant>(`${TENANTS}${p`/${slug}`}`, { method: 'PATCH', body }),
  /** Rescue a sub-tenant's users (400 for the system tenant itself). */
  users: (slug: string, q: PageQuery = {}) =>
    authed<Paged<User>>(`${TENANTS}${p`/${slug}/users`}${query({ ...q })}`),
  user: (slug: string, id: string) =>
    authed<AdminUserDetail>(`${TENANTS}${p`/${slug}/users/${id}`}`),
  // Bodyless: the server refuses any field (only a generated password is issued).
  resetPassword: (slug: string, id: string) =>
    authed<PasswordReset>(`${TENANTS}${p`/${slug}/users/${id}/reset-password`}`, { method: 'POST' }),
  /** 409 when the user has passkeys but no password. */
  resetMfa: (slug: string, id: string) =>
    authed<void>(`${TENANTS}${p`/${slug}/users/${id}/reset-mfa`}`, { method: 'POST' }),
}
