// Tenant placement (docs/api/management.md, Tenants): labels and the create form's preview.
import type { CreatablePlacement, TenantPlacement } from '@/api/types'
import { tenantOrigin } from '@/stores/tenant'

export const PLACEMENT_LABELS: Record<TenantPlacement, string> = {
  subdomain: 'Subdomain',
  apex: 'Apex',
  apex_realm: 'Realm on the apex',
  custom: 'Custom domain',
  custom_realm: 'Realm on a custom domain',
}

/** The create form's choices, in display order (never `apex`). */
export const CREATABLE_PLACEMENTS: CreatablePlacement[] = [
  'subdomain',
  'apex_realm',
  'custom',
  'custom_realm',
]

export function isCustom(p: TenantPlacement): p is 'custom' | 'custom_realm' {
  return p === 'custom' || p === 'custom_realm'
}

/**
 * The base URL (= issuer) a tenant would get, mirroring `Config::tenant_base_url`. Only for a
 * tenant not created yet: existing ones carry the server's `base_url`. Assumes the page is the
 * system tenant's, which always lives on its subdomain, so the apex is the current host minus
 * its first label; scheme and port always follow `PUBLIC_URL`, i.e. the current page.
 */
export function previewBaseUrl(
  placement: CreatablePlacement,
  slug: string,
  host: string,
  loc: Pick<Location, 'protocol' | 'host' | 'port'> = window.location,
): string {
  const port = loc.port ? `:${loc.port}` : ''
  switch (placement) {
    case 'subdomain':
      return tenantOrigin(slug, loc)
    case 'apex_realm':
      return `${loc.protocol}//${loc.host.slice(loc.host.indexOf('.') + 1)}/realms/${slug}`
    case 'custom':
      return `${loc.protocol}//${host}${port}`
    case 'custom_realm':
      return `${loc.protocol}//${host}${port}/realms/${slug}`
  }
}
