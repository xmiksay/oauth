import { defineStore } from 'pinia'
import { ref } from 'vue'

/**
 * The tenant the server wrote into `index.html` (`<meta name="oauth-tenant">`, see `spa.rs`).
 * Absent only under the Vite dev server, which serves its own `index.html`. Authoritative
 * whenever present: realm tenants (`/realms/{slug}`) share their host with the apex, so only
 * the meta tells them apart.
 */
export function tenantFromMeta(doc: Pick<Document, 'querySelector'> = document): string | null {
  return doc.querySelector('meta[name="oauth-tenant"]')?.getAttribute('content') || null
}

/**
 * The tenant of a `{slug}.{base host}` hostname: its first label. `null` only for a
 * single-label host such as the dev apex `localhost`. Only a dev-server fallback: wrong on a
 * production apex serving the tenant placed there (`id.example.com` is not tenant `id`) and on
 * a realm page (`/realms/{slug}` on a shared host), hence {@link currentTenant}.
 */
export function tenantFromHostname(hostname: string): string | null {
  const [first, ...rest] = hostname.toLowerCase().split('.')
  return first && rest.length > 0 && rest.every(Boolean) ? first : null
}

/** Origin of tenant `slug`: the current host with its first label swapped. */
export function tenantOrigin(
  slug: string,
  loc: Pick<Location, 'protocol' | 'host'> = window.location,
): string {
  const base = loc.host.slice(loc.host.indexOf('.') + 1)
  return `${loc.protocol}//${slug}.${base}`
}

/**
 * Admin center of the system tenant, as seen from a single-label dev apex. `slug` defaults to
 * `SYSTEM_TENANT_SLUG` of the dev `.env` under the Vite dev server, else `system` (see
 * `tenant-defines.ts`).
 */
export function systemAdminUrl(
  loc: Pick<Location, 'protocol' | 'host'> = window.location,
  slug: string = __SYSTEM_TENANT_SLUG__,
): string {
  return `${loc.protocol}//${slug}.${loc.host}/admin`
}

/**
 * The page's tenant: the server's `<meta>` first (the only source on a realm page, which
 * shares its host); under the Vite dev server the host's first
 * label, or on the single-label dev apex the dev `.env`'s `APEX_TENANT`, which must name the
 * tenant the server stores on the apex (the server ignores the variable once it adopted it; the
 * SPA can't read the placement yet). `null` without one, and always in builds and tests: the
 * dev apex then redirects to the system admin center.
 */
export function currentTenant(
  doc: Pick<Document, 'querySelector'> = document,
  hostname: string = location.hostname,
  apexTenant: string = __APEX_TENANT__,
): string | null {
  return tenantFromMeta(doc) ?? tenantFromHostname(hostname) ?? (apexTenant || null)
}

export const useTenantStore = defineStore('tenant', () => {
  // Fixed for the page's lifetime: another tenant is another base URL (host or
  // `/realms/{slug}`) with its own `index.html`, hence a full navigation.
  const slug = ref<string | null>(currentTenant())
  return { slug }
})
