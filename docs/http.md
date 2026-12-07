# HTTP surface

A tenant's address follows its stored placement (`tenants.placement`, fixed at creation):
`subdomain` tenant `{t}` lives only at `{t}.{PUBLIC_URL host}[:port]`, its issuer is that
origin; the optional `apex` tenant (adopted once from `APEX_TENANT`) lives only on the apex
instead (`PUBLIC_URL` is its origin and issuer; its subdomain → 404;
[deploy.md](deploy.md#apex-tenant)); an `apex_realm` tenant `{t}` lives only under
`{PUBLIC_URL}/realms/{t}` (issuer `{PUBLIC_URL}/realms/{t}`, discovery at
`{issuer}/.well-known/openid-configuration`, every route below under that prefix; see
[Realm tenants](#realm-tenants)); a `custom` tenant lives only at the root of its own host
(`tenants.host`, issuer `{scheme}://{host}[:port]`), a `custom_realm` tenant `{t}` only
under `/realms/{t}` of its host ([Custom hosts](#custom-hosts)). `Config::tenant_base_url` (issuer, every URL handed out) /
`tenant_origin` (CSRF / CORS / WebAuthn origin) / `tenant_rp_id` take the tenant and are the
only places that map it to its address, so issuer, redirect URIs, CSRF / CORS origin, RP ID,
links and federation callback all follow it.
`tenancy::resolve_host` gates every route but the probes. The request authority is the
absolute-form target / HTTP/2 `:authority` if present, else `Host` (RFC 9112 §3.2.2); more
than one `Host` header → 400. It must match exactly: ASCII case-insensitive, the scheme's
default port (`:443` for https, `:80` for http) spelled out counts as none; another port, trailing dot, nested label or
IP literal → 404. `X-Forwarded-Host` / `Forwarded` are never trusted. Unknown or disabled
tenants are 404 everywhere, and so are enabled tenants whose slug today's rules reject or
that hold a slug the system tenant was renamed away from (`retired_tenant_slugs`), or whose
custom host is now `PUBLIC_URL`'s host or a name under it (startup
refuses to run with any — rename or disable them). Without an `apex` tenant the apex serves
only `GET /` → 302 `{scheme}://{SYSTEM_TENANT_SLUG}.{host}/admin` and the Telegram webhook (404 on tenant
hosts); with one, the webhook and that tenant's routes (404 while it is disabled). Either way the
apex looks up its tenant in the database on every request but the webhook (database down → 500, also
for the redirect). Other paths below are per tenant base URL (host, or host + `/realms/{slug}`).

Trust model: issuer, redirect URLs and the CSRF origin all derive from `PUBLIC_URL` plus
the tenant's slug in the DB, never from request text, so a client choosing its `Host`
only reaches a tenant it could visit anyway. Hence no shared cache or CDN in front may
key responses on the path without the host, and the ingress must forward `Host`
unchanged (ingress-nginx: leave `use-forwarded-headers` off unless another trusted
proxy sits in front; the server ignores the forwarded host either way).

| Route | Listener | Module |
|---|---|---|
| `GET /healthz` — process alive, no DB dependency (any host) | app | `health` |
| `GET /readyz` — migrations done + DB ping, else 503 (any host) | app | `health` |
| `GET /` on the apex → 302 to the system admin portal (without an `apex` tenant) | app | `tenancy` |
| `POST /telegram/webhook` on the apex — bot updates, secret-token authenticated ([telegram.md](telegram.md)) | app | `telegram::webhook` |
| `GET /.well-known/openid-configuration` (CORS: [cors.md](cors.md) for this and JWKS / token / userinfo / revoke, incl. `OPTIONS` preflights) | app | `oidc::discovery`, `cors` |
| `GET /discovery/keys` — JWKS (next + active + unexpired retired), `max-age=300` | app | `oidc::discovery` |
| `GET /oauth2/authorize` | app | `oidc::authorize` |
| `POST /oauth2/token`, `POST /oauth2/devicecode` (RFC 8628 device authorization) | app | `oidc::token`, `oidc::refresh_grant`, `oidc::device_grant`, `oidc::device_authorization` |
| `GET\|POST /oauth2/userinfo` | app | `oidc::userinfo` |
| `POST /oauth2/introspect` (RFC 7662) | app | `oidc::introspect` |
| `POST /oauth2/revoke` (RFC 7009) | app | `oidc::revoke` |
| `GET /oauth2/logout` (RP-initiated), `POST` (confirmation page, CSRF-checked) | app | `oidc::logout` |
| `GET /api/authn/tx/{id}`, `POST …/{password,totp,recovery,passkey/options,passkey,telegram/send,telegram,enroll/totp,enroll/totp/confirm,enroll/passkey/options,enroll/passkey,enroll/continue,change-password,consent,federation/{idp},discover}` — login JSON API, contract in [api/authn.md](api/authn.md) | app | `authn` |
| `GET /federation/callback` — return from an upstream identity provider ([federation.md](federation.md)) | app | `authn::federation` |
| `POST /api/authn/password-reset`, `POST /api/authn/email/{verify,reset,invite,invite/passkey/options,invite/passkey}` — email links (the token is the credential), same contract | app | `authn::{reset,email}` |
| `POST /api/authn/device` — a device's user code entered on `/device` → login transaction, same contract | app | `authn::device_code` |
| `/api/v1/{settings,users,groups,directory-roles,applications,identity-providers,role-assignments,consents,audit-events}[/…]`, `/api/v1/me[/…]`, and on the system host only `/api/v1/tenants[/{slug}[/users[/…]]]` (system Global Admins) — management REST API, bearer tokens for the host tenant's `management-api`; contract in [api/management.md](api/management.md) (+ [applications](api/applications.md), [identity providers](api/identity_providers.md)) | app | `api` |
| `/` (the portal; apex `/` redirects without an `apex` tenant, above; with one the apex serves that tenant's SPA), `/index.html` and `/{login,logout,device,myaccount,admin}[/…]` → `index.html` with `<meta name="oauth-build" content="{version}+{commit}">`, `<meta name="oauth-tenant" content="{slug}">` and `<meta name="oauth-tenant-base" content="{base URL}">`, its `./assets/` URLs rewritten to `{base path}/assets/` (`Cache-Control: no-cache`) (incl. the public link pages `/login/reset`, `/login/invite`, `/myaccount/verify-email`) | app | `spa` |
| any other path → static file from `WEB_DIST_DIR`, else 404 | app | `spa` |
| `GET /metrics` — Prometheus text format | metrics | `metrics` |

A missing SPA build only logs a warning; SPA routes then return 404.

## Realm tenants

`tenancy::realm::strip` wraps the whole router: a path `/realms/{slug}` or
`/realms/{slug}/…` loses that prefix before routing (`/realms/{slug}` → `/`; query and
absolute-form authority kept) and leaves the slug as a `RealmPath` extension, so a realm
tenant runs exactly the routes, handlers and path extractors of a host tenant, and metric
labels / log spans carry the same route templates (never the slug). `resolve_host` then
serves it by the realm tenant of that slug placed on the request's host (`apex_realm` on the
apex, `custom_realm` with that `host` on a custom host; a subdomain tenant host's `/realms/…` is 404) — unknown, malformed or disabled realm → 404,
like an unknown host. A host serves its root tenant (the `apex` tenant, or the apex
redirect) and its realm tenants side by side: the fixed `/realms/` prefix never collides
with a root route, so slugs need no extra reservation. The probes answer `/healthz` /
`/readyz` only outside realms, the Telegram webhook only at the apex root (both 404 under
`/realms/{slug}`). `/realms`, `/realms/` and `/realms//…` are no realm path: the root
tenant's routes see them (404).

## Custom hosts

An authority that is neither the apex nor `{label}.{PUBLIC_URL host}` is a custom host
candidate (`HostKind::Custom`) when it passes the custom host rule
(`PublicUrl::check_custom_host`, the same one tenant creation validates `host` with: a
lower-case ASCII DNS name, IDN only as punycode, labels 1–63, at most 253 characters, at
least two labels, no IP address, not the apex or a name under it) after ASCII case folding,
on `PUBLIC_URL`'s port (a spelled-out default port counts as none; another port or a
trailing dot → 404). Its root is served by the `custom` tenant whose `host` it is (looked up
by the UNIQUE `custom_slot`), `/realms/{t}` by the `custom_realm` tenant `{t}` on that host;
anything else — an unknown host, a host with only realm tenants at its root, another
tenant's realm — is 404, and there is no redirect. The Telegram webhook is apex-only. The
same `Host` / `:authority` rules apply as everywhere; `X-Forwarded-Host` is never read, so a
proxy must pass the client's `Host` through. Scheme and port follow `PUBLIC_URL`
(`https://{host}` unless `PUBLIC_URL` is http or names a port), and so do the cookie rules: a
`custom` tenant has the host tenants' cookie names, a `custom_realm` tenant the per-slug ones
([Realm tenants](#realm-tenants)); its CSRF / CORS / WebAuthn origin is the custom host's.

Realm tenants share their host's browser origin. What separates them: per-tenant cookie
names (`__Host-oauth_sid_{slug}`, `__Host-oauth_tx_{slug}`, `__Host-oauth_dev_{slug}`; host
tenants keep the plain names — [authn.md](authn.md#sessions--csrf)), every session /
transaction / token lookup filtered by the tenant, issuer-checked tokens, and the strict CSP
below. The CSRF check stays `Origin` = the tenant's origin (= the host's), so it stops other
origins but not one realm tenant's page acting on another. What they share, accepted and
documented ([deploy.md](deploy.md#realm-tenants-isolation)): the passkey RP ID and the origin
itself — `sessionStorage`, and the reach of same-origin script, which passes another realm
tenant's CSRF check with that tenant's session cookie attached.

## Security headers

Every response (`headers::security_layers`, outermost layer, so redirects, 404s and the
probes too) carries, unless a handler set the header itself (none does):

- `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'` (`headers::CONTENT_SECURITY_POLICY`)
- `X-Frame-Options: DENY` (framing, for browsers without `frame-ancestors`)
- `Referrer-Policy: no-referrer` (URLs carry codes and transaction ids)

The SPA's `index.html` is the only HTML the server produces (no server-rendered pages, no
auto-submitting forms: `response_mode` is `query` only). The policy has no `unsafe-inline` /
`unsafe-eval` and no flow widens it: leaving the SPA — to a client's redirect URI, an upstream
IdP, a post-logout redirect — is a top-level `location.assign`, which CSP doesn't govern;
SPA forms submit through same-origin `fetch`, so `form-action 'self'` never meets a
cross-origin redirect; passkeys are `navigator.credentials` calls; `img-src data:` covers the
empty favicon. Non-HTML responses (JSON, assets) get the same policy: it does nothing there
unless a browser is tricked into rendering one as a document, where it still protects. The
Vite dev server serves its own `index.html` without it (in dev, Vite injects CSS as inline
`<style>` elements). Rules this puts on the SPA: [frontend.md](frontend.md#content-security-policy). It is also the main XSS
guard for realm tenants, which share one browser origin ([Realm tenants](#realm-tenants)).
