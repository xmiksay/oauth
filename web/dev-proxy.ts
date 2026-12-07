/**
 * Backend routes the Vite dev server proxies (a key starting with `^` is a regex). The tenant is
 * the host (`acme.localhost:5173`), so these are root paths on every host; Vite's own modules
 * (`/src`, `/node_modules`, `/@vite`…) never start with one of them. Realm tenants
 * (`/realms/{slug}/…`) go to the backend whole, SPA pages included: it serves them from the
 * `web/dist` build (`make web-build`; no hot reload there) with the realm's base URL in the page.
 */
export const BACKEND_PROXY_PATTERN = '^/(api|oauth2|\\.well-known|discovery|realms)(/|$)'

export function isProxied(path: string): boolean {
  return new RegExp(BACKEND_PROXY_PATTERN).test(path)
}
