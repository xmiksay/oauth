/**
 * The tenant's base URL (= OIDC issuer) and its path. A tenant on its own host has its origin
 * as base; a realm tenant shares the host and lives under `/realms/{slug}`, so every route, API
 * call and asset of the SPA goes under that path. The server writes the base URL into
 * `index.html` (`<meta name="oauth-tenant-base">`, see `spa.rs`); under the Vite dev server
 * (no meta) it is the page's origin.
 */
export function tenantBaseUrl(
  doc: Pick<Document, 'querySelector'> = document,
  origin: string = window.location.origin,
): string {
  const raw = doc.querySelector('meta[name="oauth-tenant-base"]')?.getAttribute('content')
  if (!raw) return origin
  try {
    const url = new URL(raw)
    // Only ever a path on this page's own origin: the base is the OIDC authority.
    if (url.origin !== origin) return origin
    return `${url.origin}${trimSlashes(url.pathname)}`
  } catch {
    return origin
  }
}

function trimSlashes(path: string): string {
  return path.replace(/\/+$/, '')
}

/** Path of a base URL: `''` for a host tenant, `/realms/{slug}` for a realm tenant. */
export function tenantBasePath(base: string = tenantBaseUrl()): string {
  try {
    return trimSlashes(new URL(base).pathname)
  } catch {
    return ''
  }
}

/** An absolute path (`/api/v1/users`) under the tenant's base path; other values unchanged. */
export function underBase(path: string, basePath: string = tenantBasePath()): string {
  return path.startsWith('/') && !path.startsWith('//') ? `${basePath}${path}` : path
}

/** A browser path (`location.pathname`) as a route path, i.e. without the base path. */
export function routePath(pathname: string, basePath: string = tenantBasePath()): string {
  if (!basePath) return pathname
  if (pathname === basePath) return '/'
  return pathname.startsWith(`${basePath}/`) ? pathname.slice(basePath.length) : pathname
}
