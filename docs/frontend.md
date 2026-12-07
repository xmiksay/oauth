# Frontend (`web/`)

Part of the [architecture](architecture.md); backend contracts in
[api/authn.md](api/authn.md) and [api/management.md](api/management.md).

One Vue 3 SPA (TypeScript, Tailwind v4, Pinia, vue-router) with the `/` portal, the `/device` page
and four areas — `/login`, `/logout`, `/myaccount`, `/admin` — built to `web/dist` and served by the
backend same-origin on every tenant host (`spa`). The tenant comes from the server: the backend
writes `<meta name="oauth-tenant" content="{slug}">` into `index.html` (`stores/tenant`
`currentTenant`) — the host can't tell, since the apex tenant is served on the apex, whose first
label is no slug. Only under the Vite dev server (no meta) is it the first hostname label; a
single-label dev apex like `localhost` takes `APEX_TENANT` from the repo's `.env`
(`__APEX_TENANT__`; it stays set there for this, although the server ignores it once it stored
that tenant on the apex) or, without one, redirects to `<system slug>.<host>/admin`, the slug being
`SYSTEM_TENANT_SLUG` from that `.env`, which `vite.config.ts` bakes in as `__SYSTEM_TENANT_SLUG__`,
default `system` (`tenant-defines.ts` also refuses a malformed slug or an `APEX_TENANT` equal to
it). Only the dev server reads the `.env`: `vite build` and vitest always get `system` / no apex
tenant, so tests are hermetic and a local `.env` can't break a build. Another tenant's origin comes
from the tenant object's `base_url` (management API), never from swapping host labels — except the
create-tenant form's preview of a not-yet-created tenant (`areas/admin/access/placement`
`previewBaseUrl`, mirroring `Config::tenant_base_url`: the system tenant's page is always on its
subdomain, so the apex is the current host minus its first label, and scheme and port are the
page's). Whether the page's tenant IS the system tenant comes from
`me.tenant_is_system` (`auth.isSystemAdmin` = that + GlobalAdmin), never from the host label; dev
runs Vite on `*.localhost:5173`, proxying backend paths with the `Host` kept
(`PUBLIC_URL=http://localhost:5173`).

**Base URL (realm tenants).** A realm tenant (`{apex}/realms/{slug}`) shares its host, so the SPA
runs under a path: the server also writes `<meta name="oauth-tenant-base" content="{base URL}">`
(= the issuer) and `lib/base` reads it (`tenantBaseUrl`, ignored unless on the page's own origin;
no meta → `location.origin`). From it: the OIDC authority and the built-in clients' redirect /
post-logout URIs (`auth/oidc`), the router history base (`createWebHistory(tenantBasePath() + '/')`),
every `request` path (`api/client` prefixes absolute paths with `underBase`, so `apiPath` and the
login API client stay base-relative), the sign-out fallback (`AppHeader`) and the re-auth
`returnTo` (`routePath` strips the base again). Assets: `vite.config.ts` builds with the relative
base `./`, the server rewrites `index.html`'s `./assets/` URLs to `{base path}/assets/` and chunks /
CSS resolve relative to the entry module, so one build serves `/` and `/realms/{slug}/`. The Vite
dev server proxies `/realms/…` whole to the backend, which serves realm pages from `web/dist`
(`make web-build` first; no hot reload there). Other tenants' addresses come from the Tenant
`base_url` (Tenants page), not `origin` (the browser origin, shared by realm tenants).

- **Portal** (`areas/portal`, route `portal` at `/`, title "Dashboard · {tenant}"): signed in
  through the **my-account** client (`meta.area: 'myaccount'`, so no extra OIDC app; the
  callback is `/myaccount/callback` and `returnTo` brings the user back to `/`). It greets the
  user (`GET me`), shows tiles for My Account and — only with a directory role
  (`auth.isAdmin`) — the Admin center, plus quick links to Security info, Devices & sessions
  and App permissions. `meta.areaInTitle: false` keeps "My Account" out of its page title.
- **Build footer** (`components/BuildFooter`, in `App.vue` under every area, signed in or not):
  `v<version> · <commit>` from `<meta name="oauth-build" content="<version>+<commit>">`, which
  the server writes into `index.html` (`lib/build` `buildFromMeta`, split at the last `+`), so the
  SPA always names the binary serving it. Without the meta (Vite dev server) it renders nothing.
  `App.vue` is a `min-h-screen` flex column, so page roots use `flex-1`, not `min-h-screen`.
- **App launcher** (`components/AppLauncher`, in the shared `AppHeader` of the portal, My
  Account and the admin center, on every screen size): a grid button (`aria-expanded`,
  `aria-controls`) toggling a small nav of Dashboard, My Account and Admin center (only with
  `auth.isAdmin`), the current one `aria-current="page"` with a check mark. Opening focuses the
  first entry; Escape (focus back to the button), a click outside, tabbing out or a navigation
  closes it. While open it listens for Escape on `document`, so it closes even when focus has
  left it (e.g. fallen to `body`).
  Switching areas switches the OIDC client (`auth.use`), which drops `me`; the
  target layout's `SignedInGate` reloads it with that area's token. `GET me` reports
  `directory_roles` for any client's token, so the launcher's Admin entry is right in My
  Account too.
- **Admin side nav** (`AdminLayout`): below `md` it's an overlay toggled by `AppHeader`'s
  "Toggle navigation" button. While open it listens for Escape on `window` (after `document`'s
  listeners, so one the app launcher took, `defaultPrevented`, isn't its too) and closes on one
  with focus inside `<nav id="side-nav">` or fallen to `body` (e.g. a tap on the nav's
  background), focus back to the toggle through `AppHeader`'s exposed `focusMenuButton()`;
  Escapes from the main content, dialogs or the header never touch it. A backdrop click closes it
  and focuses the toggle too. Crossing the `md` breakpoint (`matchMedia` `change`) resets it to
  closed, so no stale open state reappears, moving focus to `<main>` if it was inside the nav.
- **Page layers and header height** (`style.css` `@theme`): `--z-index-backdrop` <
  `--z-index-sidenav` < `--z-index-header` give the utilities `z-backdrop` / `z-sidenav` /
  `z-header`; `--spacing-header` (the sticky `AppHeader`'s height) gives `h-header`, and the
  mobile side nav and its backdrop start at `top-header`. Only page-level layers belong there: a
  z-indexed element is the stacking context of its children, so the header's menus sit above
  the side nav because the header does, without a z-index of their own.
- **Login** (`areas/login`): `useLoginFlow` drives the login transaction of
  [api/authn.md](api/authn.md) — `GET` the step view, `POST` each step, follow
  the final `redirect` with `window.location.assign`. Same-origin `fetch` sends
  the tx-binding cookie and the `Origin` the CSRF check expects. `404` → "sign-in
  expired" (restart from the app), `409 wrong_step` → reload the view, `429` →
  form locked for `Retry-After` seconds; wrong credentials get one generic
  message. The page renders no external links (the `tx` id stays in this
  browser; the server also sends `Referrer-Policy: no-referrer`).
  When the step view's `features.password_reset` is set, the password step offers
  "Forgot password?": a detour form (`ForgotPasswordForm`, email prefilled) that
  `POST`s `/api/authn/password-reset` and always shows the same "if an account
  exists…" sentence; "Back to sign in" returns to the untouched transaction.
  The step view's `factors`
  decides which methods a step shows. With `passkey` in it and WebAuthn in the
  browser, the password step offers "Sign in with a passkey" plus autofill
  (conditional mediation, email field `autocomplete="username webauthn"`), and the
  MFA step "Use a passkey". The server keeps only the newest challenge per tx, so
  the button aborts the pending autofill `get()` (AbortController) and fetches fresh
  options; the autofill restarts (fresh options) whenever the password step is idle
  again, and fails silently. A dismissed dialog is a soft note, never an error.
  With `telegram` in the MFA step's `factors` (`TelegramFactor`; the initial mode when the
  user has no authenticator app), "Send code via Telegram" `POST`s `…/telegram/send`
  (`{ sent, expires_in }`, not a step view — the step stays) and only then shows the
  6-digit input and "Send a new code" (each send replaces the previous code); the code goes
  to `…/telegram` exactly like `…/totp`. `502 delivery_failed` → "Couldn't send the code
  via Telegram", `401 invalid_code` → "Wrong or expired code…", `503 telegram_unavailable`
  (no bot on the server) → "Telegram sign-in is unavailable…" and the MFA step stays;
  404 / 409 / 429 as above.
  Step `mfa_enroll` ("Set up a second factor", `MfaEnrollStep`; MFA policy, the user has
  no factor): "Use an authenticator app" `POST`s `…/enroll/totp` and shows the QR code /
  secret with a code input (`…/enroll/totp/confirm`); the confirmation's `recovery_codes`
  are shown in `SecretOnceDialog` and only closing it continues (`useLoginFlow.resume`
  `POST`s `…/enroll/continue` for the next step / redirect, so the code is issued only then).
  A view with no `factors` (reloaded after confirming) shows just "Continue". The secret and the codes live only in the
  step component's local refs. "Create a passkey" (WebAuthn available) runs
  `…/enroll/passkey/options` → `create()` → `…/enroll/passkey`.
- **Federation (login)**: the password step shows a "Sign in with {name}" button per
  `idps` entry (below an "or" divider). A click `POST`s `…/federation/{idpId}` and follows the
  returned upstream authorize URL with a full page load (`lib/navigate.navigateTo`, never a
  router push; every button is disabled meanwhile and the card says "Redirecting to {name}…").
  With `features.federation`, leaving the email field `POST`s `…/discover` once per distinct
  address that has an `@`; an `idp` answer adds "Your organization signs in with {name}" +
  "Continue with {name}" above the password field. Discovery never blocks the form and any
  failure (a 429 included) just means no suggestion. With `idp_hint` at the password step the
  page redirects to that provider at once — at most once per page load, and **never when the URL
  has `?error=`**: the federation callback appends it after a failed upstream sign-in, so
  auto-redirecting again would loop; the hint is then a plain button (also when it isn't among
  `idps`) and the error (`federation.ts`: `upstream_failed`, `upstream_no_email`,
  `account_exists`, `account_disabled`, `not_linked`, `email_domain_not_allowed`, else
  "failed") sits above the form. A view with `notice: "link_unavailable"` (a parked link
  dropped because its provider was disabled / deleted) says so above the password form.
  `/login?error=…` without a `tx` shows "…failed or the sign-in expired". Step `link`
  (`LinkStep`) reuses the password form (email prefilled with the upstream address, passkey
  button, no providers, no discovery) to sign in to the existing account the identity gets
  linked to; MFA / consent follow as usual. There, `409 already_linked` stays on the step with
  "…already has a linked identity at this provider…", and `409 link_unavailable` reloads the
  view (back at the password step) with "The identity provider is no longer available…".
  `link.idp` is typed nullable and renders as "the identity provider".
- **Email links** (`areas/email`): `/login/reset`, `/login/invite` (choose a
  password → `POST /api/authn/email/reset|invite`) and `/myaccount/verify-email`
  (`POST /api/authn/email/verify`). They are **public** routes — no `meta.area`,
  so the guard never starts a sign-in (`/myaccount/verify-email` is a top-level
  static route that outranks the signed-in `/myaccount` subtree). `useLinkToken`
  reads `#token=` (the fragment: never sent to any server) once and immediately
  `router.replace`s it out of the URL; the
  token lives only in component state — never in a store or browser storage.
  The verify page waits for a "Confirm email address" click instead of POSTing on
  load, because mail link scanners open links and would consume the token.
  `invalid_token` → "This link is invalid, has expired or was already used." and
  the form goes away. The invite page also offers "Create a passkey instead"
  (`…/invite/passkey/options` → `create()` → `…/invite/passkey`).
- **Device code** (`areas/device`, route `device` at `/device`, public — no `meta.area`): the
  RFC 8628 verification page. It takes the code the device shows (prefilled from `?user_code=`
  of `verification_uri_complete`, which it `router.replace`s out of the URL — it still waits
  for a click), `POST`s `/api/authn/device` and follows the returned `/login?tx=…` with a full
  page load (`navigateTo`, only `isWebUrl`). `401 invalid_code` → "That code is invalid or has
  expired…", `429` → "Too many attempts…". The login flow ends back here: `?result=approved`
  shows "Your device is now signed in", `?error=access_denied|consent_required|expired_token|
  login_required` (else a generic line) explains the outcome above the form. In the login flow a
  view with `device: true` gets the title "Confirm device sign-in" and `ConsentStep`'s device
  mode: "Sign in to {client} on another device as {email}?", a warning never to enter a code
  someone else supplied, the resource's scopes (when there is a resource) and Deny / Allow.
  The admin app's Authentication tab has "Allow the device code flow" (`device_code_enabled`,
  saved with the redirect URIs; disabled like the rest of that form for built-in apps and
  without app write access). Confidential clients also get "Require PKCE" (`pkce_required`,
  same form and rules; hidden for public clients, which can't turn it off). Public clients
  instead get "Allow http://localhost redirect URIs" (`allow_localhost_redirect`, same form
  and rules, under the redirect URIs; warns that localhost isn't guaranteed to be loopback,
  RFC 8252 §8.3, and to prefer 127.0.0.1; hidden for confidential clients).
- **Logout** (`areas/logout`): the RP-initiated-logout confirmation page
  (`POST /oauth2/logout`) and the `?signed_out=1` view.
- **My Account email & notifications**: the Profile page's `EmailSection` shows the
  verified badge, "Send verification link" (`POST me/verify-email`) and "Change
  email" (new address + re-authentication via `ReauthPrompt`'s slot →
  `POST me/email`; the change applies when the link sent to the new address is
  opened) — both only when `GET me` reports `features.email`. `/myaccount/notifications`
  edits `GET/PUT me/notifications` (Telegram column only while `channels.telegram`, i.e. a
  bot is configured and the user linked a chat — otherwise, with `features.telegram`, a
  pointer to Security info; email notifications go only to a verified address). In the admin center, "New user"
  can send an invitation (`invite: true`, no password) when `features.email`, and a
  user without a password gets "Resend invitation" (`POST users/{id}/invite`). "New user" can
  also mark the address verified (`email_verified: true`), and the user page shows the
  verified badge with a confirmed "Mark email verified / unverified" toggle
  (`PATCH users/{id}` `{ email_verified }`).
- **Passkeys** (`src/webauthn`): hand-rolled base64url and JSON ⇄ WebAuthn
  conversion (no `parseCreationOptionsFromJSON`), `createPasskey` / `getPasskey`;
  `NotAllowedError` / `AbortError` become `PasskeyCancelled`, which `ErrorAlert`
  renders as a plain note. Sensitive `me/…` calls take a `Reauth` (`{password}` or
  `{passkey}`): `ReauthPrompt` offers the password when `has_password` and a
  passkey (`me/reauth/options` → `get()`) when `mfa.passkeys > 0`. Security info
  lists passkeys (synced = `backup_state`), renames inline, removes after re-auth,
  and adds in two dialogs — re-auth → creation options, then a separate "Create
  passkey" click, since a browser may allow only one WebAuthn call per user gesture.
  Only a dismissed browser dialog keeps that second dialog open: any server answer
  closes it (the challenge is spent; retrying would orphan a credential on the
  authenticator) and the user re-authenticates for fresh options. A user with a
  passkey but no password shows as "Passkey only" in the admin center, without
  "Resend invitation".
  A passkey-only user's Password card becomes "Set a password" (passkey re-auth, no
  current-password field). The admin user detail has a Passkeys card (remove per
  passkey); Reset MFA also removes passkeys, and both explain the server's 409 for a
  user without a password.
- **Telegram** (Security info `TelegramSection`, only when `GET me` reports
  `features.telegram`): "Link Telegram" → `ReauthPrompt` → `POST me/telegram/link` →
  `window.open` of the bot deep link (`noopener,noreferrer`; also shown as a fallback
  anchor) while it polls `GET me/telegram` every 3 s until `linked` (then re-reads `me`)
  or `expires_at` passes ("The link expired"); Cancel / unmount stop polling. The link
  carries a single-use bearer code, so it lives only in the section's local state (like a
  one-time secret) and is dropped when done. "Unlink" → re-auth → `DELETE me/telegram`
  (404 = already unlinked). The admin user detail shows "Telegram linked"; Reset MFA
  unlinks it too.
- **MFA policy** (admin): Settings (`TenantSettings`) has "Multi-factor authentication"
  (`mfa_policy` optional / required, Global Admins only); an app's Token configuration tab
  (`AppTokenConfig`) has its override (`inherit` / `required`), editable wherever the token
  lifetimes are (built-in apps: Global Admins). Both PATCH only when changed.
- **Logout** (admin): Settings has "Sign-out revokes refresh tokens"
  (`logout_revokes_refresh_tokens`, Global Admins only); an app's Authentication tab
  (`AppAuthentication`) has the back-channel logout URI (empty → `null`) and the
  "session id required" flag (non-built-in apps). See
  [backchannel_logout.md](backchannel_logout.md).
- **Client secrets** (admin): Settings has "Allow client secrets that never expire"
  (`allow_non_expiring_secrets`, Global Admins only); an app's Certificates & secrets tab
  (`AppSecrets`) offers "Never" as an expiry only when the tenant allows it (read from
  `GET settings`) and lists such secrets as "Never". Caller-supplied values are an API /
  automation feature, not offered in the UI.
- **Tenants** (admin `areas/admin/access/TenantsPage`, nav "Tenants": only for a Global Admin
  of the system tenant, `auth.isSystemAdmin`): list, create (`CreateTenantDialog`; first admin's one-time password via `SecretOnceDialog`),
  edit, enable / disable (not offered for the system tenant nor an `apex` one: the server
  refuses both, 403). The list shows each tenant's placement (`placement.ts`
  `PLACEMENT_LABELS`, the custom host under it) and links its `base_url`. Create picks a
  placement — `subdomain` (default), `apex_realm`, `custom`, `custom_realm`; `apex` is never
  offered, it only comes from the `APEX_TENANT` adoption and shows read-only — with a host input
  only for the custom ones (format hint and a lower-case LDH `pattern`, never folded, so the
  browser flags `Login.Contoso.com` or `host:8443` before a round trip; the server validates,
  its 400 / 409 render through `ErrorAlert`) and a preview of the resulting issuer / base URL; it sends `placement` always and
  `host` only for a custom placement (a host typed before switching back is dropped). Placement,
  host and base URL are fixed at creation: the edit dialog (`EditTenantDialog`) only shows them. Every tenant but the system one links "Users" to
  `/admin/tenants/{slug}/users` (`TenantUsersPage`, also for disabled tenants), whose
  `TenantUsersList` (fresh search, page and selection per tenant because AdminLayout keys the
  page on `:slug` via `adminPageKey`) lists `tenants/{slug}/users` (search; disabled / "No password" badges) and, for the
  selected user (`aria-current` row), `TenantUserPanel` (headed by the user's email) shows directory roles and the MFA summary (`users/UserBadges`, shared with the
  user detail) with "Reset password" (temporary password shown once, held only in the panel's ref)
  and "Reset MFA" (disabled without factors; the server's 409 for passkeys without a password is
  explained, `users/mfa.ts`). The selection is independent of the list: only a click on another
  row or the panel's "Close" changes it — no reload (search, page, failed load, a stale response)
  unmounts the panel or a password it shows. After a reset the panel reloads its own user; the
  list refreshes only once the password dialog is closed (`ResetPasswordButton` `done`). The page renders nothing but a note for anyone else.
- **Group detail** (admin `areas/admin/groups/GroupDetail`): properties, direct user members
  (add through `PrincipalPicker`, remove; group-mapping badges), then `GroupNesting` — member
  groups (`groups/{id}/member-groups`: add through a group `PrincipalPicker`, remove after
  confirming; a refused cycle / depth shows its 400 message) next to "Member of"
  (`groups/{id}/member-of`) — and `TransitiveMembers` ("Effective members",
  `groups/{id}/transitive-members`: every user directly or through member groups, with the
  groups it comes through, "direct" or "via A → B"). Writes are hidden without
  `canWriteUsers`; any member or member-group change reloads the effective members.
- **Managed by apply**: apps, groups, users and identity providers (list + detail) with
  `managed` (created or adopted by `oauth apply`, [provisioning.md](provisioning.md)) carry a
  `ManagedBadge` in lists / user badges, on the identity provider detail page and on the client
  secret apply registered (`AppSecrets`); the app and group detail
  pages show a notice instead (`ManagedNote`; app: the next apply overwrites declared settings; group: it
  restores the declared description, members and member groups, and a group renamed beyond letter case is deleted and
  re-created).
  Editing stays allowed (the server doesn't lock managed objects).
- **Identity providers** (admin `areas/admin/federation`, nav "Identity providers"): list
  (`usePagedList`, no search) and detail pages over `identity-providers`; anyone with a directory
  role reads, only a Global Admin (`auth.isGlobalAdmin`) sees create / save / enable–disable /
  delete. `IdpForm` serves the create dialog and the detail page (`idpForm.ts` holds the field
  ⇄ body mapping and `changedIdpFields`, so a PATCH carries only changed fields). Creating starts
  with a "Provider type" picker (`PRESETS` — OpenID Connect, Google, Microsoft Entra ID, GitHub;
  `applyPreset` fills the suggested name, issuer and scopes, all still editable); on the detail
  page the kind is a read-only label (the server fixes it at creation). For a new Entra provider a
  directory-ID helper (`entraUrls`) fills the URLs: a GUID gives the single-tenant issuer
  `…/{id}/v2.0` (default discovery), `organizations` / `common` give the multi-tenant
  `…/{tenantid}/v2.0` issuer plus that discovery URL. Fields follow the kind: `hosted_domain` only
  for `google`, `allowed_tenants` only for a multi-tenant (`isMultiTenant`) Entra issuer, and
  `github` hides discovery URL, client authentication and both trust flags, and marks the client
  secret required while the provider is enabled (the server refuses an enabled GitHub provider
  without one; "Remove the secret" is disabled then). `toInput` sends those kind-specific values
  only for their kind (`null` / `[]` / `false` otherwise). Ticking "Trust the provider's email addresses"
  shows a risk note (new accounts get whatever address the provider reports; for a multi-tenant
  Entra issuer, only with allowed tenants). The client
  secret is write-only: the server only reports `has_secret` ("Secret set" / "No secret"); a typed
  secret lives in the form's local ref and is gone once saved (the form re-mounts) — an empty
  field keeps the secret, "Remove the secret" sends `client_secret: null`. The detail page shows
  `redirect_uri` with a copy button and, when `users_only_via > 0`, a lockout warning that the
  disable and delete confirmations repeat. It also shows `linked_users`; a save that repoints the
  provider (`issuer`, `client_id` or `discovery_url`) first asks for confirmation
  (`relinkWarning`) when `linked_users > 0` (the server unlinks them all) or when the issuer /
  discovery URL moves without a new secret while one is stored (the server drops it). Below it,
  `GroupMappings` lists the provider's group mappings (`usePagedList`) and, for a Global Admin,
  adds one (claim, value, a group from `PrincipalPicker`) or removes one after confirming. The admin user detail lists `identities` ("Linked
  identities", unlink for `canWriteUsers`; the server's 409 for the last sign-in method shows in
  the dialog). My Account → Security has `LinkedAccountsSection` (hidden when nothing is linked or
  available): "Link {name}" → `ReauthPrompt` → `POST me/identities/{idpId}/link` → full-page
  redirect to the provider, which returns to `/myaccount/security?federation=linked` or
  `?federation_error=…` (`upstream_failed`, `already_linked`, `account_disabled`,
  `session_ended`); the section shows the outcome — "Linked {idp_name} ({email})" from the
  newest identity after reloading the list — and `router.replace`s the parameter away.
  "Unlink" → re-auth → `DELETE me/identities/{id}`.
- **Admin / My Account**: the tenant's built-in public clients `admin-portal`
  / `my-account` (code + PKCE via `oidc-client-ts`, scope
  `openid offline_access api://management-api/Directory.AccessAsUser`, authority
  = the tenant's base URL, `lib/base` `tenantBaseUrl`). One `UserManager` per area (`stores/auth`); tokens and PKCE state live
  in `sessionStorage` only. Tokens are renewed on demand with the refresh
  token, ~30 s before expiry, as ONE shared request per manager (no
  `automaticSilentRenew` timer): refresh tokens rotate and a reused one makes
  the server revoke the whole family (and audit `token.refresh_reuse`), so two
  concurrent refreshes would sign the user out (a *duplicated* tab copies
  `sessionStorage`; the loser of its first refresh just signs in again). The router
  guard (`meta.area`) starts sign-in; a management-API `401` removes the user
  and signs in again (loop-guarded), `403` renders "no permission". Sign-out
  is `end_session` with `id_token_hint` back to the area root and also drops
  the other area's tokens (same browser session).
- **API layer** (`src/api`): `client.ts` (fetch wrapper, `ApiError` with
  `code` / `description` / `retryAfter`, `errorMessage`), `management.ts`
  (bearer injection, `/api/v1` paths via `apiPath`), one typed module per resource group
  (`directory`, `applications`, `access`, `identityProviders`, `me`, `authn`), shapes in
  `types.ts` (application shapes in `appTypes.ts`, tenant shapes in `tenantTypes.ts`, WebAuthn wire shapes in `webauthnTypes.ts`, all re-exported by it). Leaving the SPA (an app's redirect URI, an identity provider) goes through
  `lib/navigate` (`navigateTo`, `isWebUrl`: never follow a non-http(s) URL a server sends).
  Lists page with `usePagedList` (cursor stack over `next_cursor`, debounced
  search; Next / Previous while a search change waits reload page 1 with it instead).
- UI hides actions the caller's directory roles (`GET me`) can't perform and
  shows the server's `403` for the rest. One-time secrets (passwords, client
  secrets, recovery codes) are shown only in `SecretOnceDialog` from
  component-local state — never in a store or browser storage.
- `index.html` uses an empty `data:` favicon (no 404 per page load); the CSP's
  `img-src` allows `data:` for it.

## Content Security Policy

The server sends a strict CSP on every response ([http.md](http.md#security-headers)):
`script-src 'self'; style-src 'self'; connect-src 'self'`, no `unsafe-inline` / `unsafe-eval`.
So the SPA must keep to:

- No inline `<script>` / `<style>` / `on*=` handler in `index.html` (Vite's build emits one module
  script and stylesheets under `/assets/`). SFC `<style>` blocks are fine: Vite extracts them.
- No `style="…"`, `:style` or `v-html` in templates — style with Tailwind classes (Vue stringifies
  static content into `innerHTML`, where an inline `style` is blocked). `csp.test.ts` checks
  `index.html`, every `.vue` template (a file without a root `<template>` fails) and, when it
  exists, the built `dist/index.html` (`make web-build` reruns it after building).
- No `eval` / `new Function`, no third-party origins for scripts, styles, fonts, images or
  `fetch` (`connect-src 'self'`; the OIDC authority is `location.origin`).
- Native form submissions stay same-origin (`form-action 'self'`): forms use `@submit.prevent`
  + `fetch`; leaving the SPA is `navigateTo`, which CSP doesn't restrict.

The Vite dev server (`make web-dev`) serves its own `index.html` without the policy, so a
violation shows only against the built SPA served by the backend (`make web-build` + `make run`).
