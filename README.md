# oauth

Entra-like multi-tenant identity provider (OAuth 2.1 / OIDC) — Rust, Axum,
SeaORM, PostgreSQL, Vue 3. Work in progress; see [docs/roadmap.md](docs/roadmap.md).

## Quick start

Requires Rust (pinned by `rust-toolchain.toml`), a C compiler (`cc`; builds
AWS-LC, the crypto provider — no cmake needed), Node 22 (`.nvmrc`) and Docker.

```sh
cp .env.example .env
sed -i "s|^OAUTH_MASTER_KEY=.*|OAUTH_MASTER_KEY=$(openssl rand -base64 32)|" .env
npm ci --prefix web
make dev-db        # Postgres 17 on 127.0.0.1:5432 + Mailpit (inbox http://localhost:8025)
make run           # backend on :8080, metrics on :9090/metrics
make web-dev       # (second terminal) SPA on http://*.localhost:5173
```

Every tenant `t` lives on its own host `t.{PUBLIC_URL host}` (the apex only
redirects to the system tenant's admin center; its slug is `SYSTEM_TENANT_SLUG`,
default `system`, see [docs/deploy.md](docs/deploy.md#system-tenant-slug)) —
except an optional apex tenant (adopted once from `APEX_TENANT`), served on the apex itself instead
([docs/deploy.md](docs/deploy.md#apex-tenant)), and realm tenants created with placement
`apex_realm`, served under `{PUBLIC_URL}/realms/{t}`
([docs/deploy.md](docs/deploy.md#realm-tenants)), and tenants on a custom domain
(placement `custom` / `custom_realm`, [docs/deploy.md](docs/deploy.md#custom-domains)). The default `.env` has
`PUBLIC_URL=http://localhost:5173`, the Vite dev server, which proxies the
backend paths with the `Host` header kept; `*.localhost` resolves to loopback
in browsers. Without Vite, `make web-build` and set
`PUBLIC_URL=http://localhost:8080` (then use port 8080 below).

Then create the system tenant and its first Global Admin (idempotent; prints
a one-time password that must be changed at first sign-in):

```sh
make bootstrap ADMIN_EMAIL=you@example.com            # RESET=1 re-issues the password
```

A tenant's apps, scopes, roles, groups, assignments and dev users can be kept
in a YAML file and applied idempotently (`make apply FILE=tenant.yaml
DRY_RUN=1` first): see [docs/provisioning.md](docs/provisioning.md).

With a Telegram bot configured (`TELEGRAM_*`, see `.env.example`), register its
webhook once with `make telegram-webhook` (`oauth telegram set-webhook`).

Sign in at <http://system.localhost:5173/admin> with that password (you are
asked to choose a new one). A tenant created there, say `acme`, is at
<http://acme.localhost:5173/admin>; its issuer is `http://acme.localhost:5173`.

`make help` lists all targets. Before pushing: `make lint && make test`
(integration tests create one database — and for one test a login role — per
test on the Postgres ≥ 17 at `TEST_DATABASE_URL`, default
`postgres://postgres@localhost:5432/postgres`: a TCP URL of a superuser (it
creates and force-drops databases and roles). With `make dev-db` instead, use
`TEST_DATABASE_URL=postgres://oauth:oauth@127.0.0.1:5432/oauth make test`.
Tests run in parallel against one server (pools grow on demand, up to 20
connections each): on `too many clients already`, raise `max_connections` or
run with `-- --test-threads=N`. `make test-db-clean` drops what killed runs left behind — never while tests
are running, it drops their databases too.
`TEST_DATABASE_URL=` (empty) starts a testcontainers Postgres 17 per test
instead, which needs Docker — CI does that). `make test` then runs the same
integration suite on SQLite (`make test-integration-sqlite`: one file per test
under `target/it-sqlite/`, removed afterwards; nothing to install — SQLite is
bundled) and on MySQL 8.4 (`make test-integration-mysql`: a throwaway
RAM-backed `mysql:8.4` container on Docker with the server flags the
application requires, stopped afterwards; or the server `TEST_MYSQL_URL`
names, e.g. `mysql://root@127.0.0.1:3306/mysql`, with a database per test
dropped after it).

## Web UI

One Vue SPA served by the backend on every tenant host `{t}.{PUBLIC_URL host}`:

| URL | What |
|---|---|
| `/` | Dashboard: greeting, tiles for My Account and (with a directory role) the Admin center, quick links; signs in as My Account |
| `/admin` | Admin center (Entra-portal-like): users, groups, app registrations (authentication, secrets, token configuration, expose an API, app roles, API permissions + admin consent), role assignments, directory roles, identity providers, audit log, settings; in the system tenant also tenants |
| `/myaccount` | My Account: profile, email, password, authenticator app + recovery codes, passkeys, Telegram, linked accounts, notifications, sessions, app permissions |
| `/login?tx=…` | Sign-in steps (password, passkey or an upstream identity provider → link an unknown identity → authenticator / recovery / Telegram code / passkey → forced password change → consent) |
| `/logout` | Sign-out confirmation / "signed out" page |
| `/device` | Enter the code a device (TV, CLI) shows to sign it in (OAuth device code grant, for apps that enable it) |

Admin center and My Account are the tenant's built-in OIDC clients
(`admin-portal`, `my-account`) and sign in like any other app. The header's app
launcher (grid button) switches between Dashboard, My Account and Admin center.

### Frontend development

`make web-dev` runs Vite on port 5173 for every `*.localhost` host, with HMR,
and proxies API, OIDC and login calls to the backend on :8080 keeping `Host`
(the backend resolves the tenant from it). The login API checks `Origin`
against the tenant's origin, so `PUBLIC_URL` must name the origin the browser
uses. The built-in apps' redirect URIs follow `PUBLIC_URL` (rewritten for every
tenant at each server start), so switching between Vite and backend-only only
needs a restart. `make web-test` runs the vitest suite; `make lint` includes
eslint + vue-tsc (`make lint-rust` / `make lint-web` run one half). Passkeys work on
`http://*.localhost` (browsers treat localhost as a secure context; RP ID =
the tenant host without the port).

## Docs

- [Architecture](docs/architecture.md) — modules, flows, token formats, jobs
- [HTTP surface](docs/http.md) — host-based tenant routing, trust model, route table
- [Frontend](docs/frontend.md) — the SPA: areas, auth state, API layer
- [Login JSON API](docs/api/authn.md) — contract for the login SPA
- [Management API](docs/api/management.md) — `/api/v1` REST contract for the admin / My Account SPAs and service apps ([`me`](docs/api/me.md), [identity providers](docs/api/identity_providers.md), [applications](docs/api/applications.md))
- [Consent](docs/consent.md) — user / admin consent and assignment required
- [Refresh tokens](docs/refresh_tokens.md) — rotation, reuse detection, multi-resource refresh (MRRT)
- [Device code](docs/device_code.md) — RFC 8628 device authorization grant
- [CORS](docs/cors.md) — cross-origin SPAs: which endpoints, allowed `web_origins`
- [Back-channel logout](docs/backchannel_logout.md) — logout, refresh-token revocation, OIDC back-channel logout delivery
- [Email](docs/email.md) — verification, password reset, invitations, security notices
- [Sign-in](docs/authn.md) — login transactions, stages, `amr`, sessions & CSRF, rate limits
- [Passkeys](docs/passkeys.md) — WebAuthn verifier, passwordless / MFA sign-in, re-authentication
- [Federation](docs/federation.md) — upstream OIDC identity providers: setup, policies, MFA trust, security model
- [Telegram](docs/telegram.md) — bot setup, webhook, sign-in codes, notices
- [Roadmap](docs/roadmap.md)
- [Deployment](docs/deploy.md) — images, environments, CI deploy secrets, release procedure; deployment requirements, non-authoritative example [`docs/examples/k8s.yml`](docs/examples/k8s.yml), `Dockerfile`

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md)
(GitHub security advisories; only the latest release is supported). No
independent security review has been done yet
([#43](https://github.com/xmiksay/oauth/issues/43)) — required before
third-party production use.

## License

[MIT](LICENSE) © 2026 Martin Miksanik. The backend crates (`Cargo.toml`) and
the SPA (`web/package.json`) declare the same licence.
