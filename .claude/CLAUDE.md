# oauth — project brief

Entra-like multi-tenant identity provider: OAuth 2.1 / OpenID Connect with
tenants, app registrations, delegated scopes + app roles, groups, consent and
directory roles. Rust (Axum, SeaORM; Postgres, MySQL 8, or SQLite for a single
instance) backend + Vue 3 SPA served same-origin. Repo: `github.com:xmiksay/oauth`.

- Architecture: [docs/architecture.md](../docs/architecture.md), HTTP surface: [docs/http.md](../docs/http.md), SPA: [docs/frontend.md](../docs/frontend.md),
  sign-in: [docs/authn.md](../docs/authn.md), passkeys: [docs/passkeys.md](../docs/passkeys.md),
  federation: [docs/federation.md](../docs/federation.md), background jobs: [docs/jobs.md](../docs/jobs.md),
  logout / back-channel logout: [docs/backchannel_logout.md](../docs/backchannel_logout.md), device code: [docs/device_code.md](../docs/device_code.md),
  CORS: [docs/cors.md](../docs/cors.md), consent + assignment: [docs/consent.md](../docs/consent.md), refresh tokens: [docs/refresh_tokens.md](../docs/refresh_tokens.md),
  `oauth apply` / bootstrap options: [docs/provisioning.md](../docs/provisioning.md)
- Roadmap / milestones: [docs/roadmap.md](../docs/roadmap.md)
- Deployment / release: [docs/deploy.md](../docs/deploy.md)

## Layout

| Path | What |
|---|---|
| `crates/server/` | bin `oauth` (`serve`, `bootstrap`, `apply`, `telegram`) + lib `oauth_server` (all modules; integration tests use it) |
| `crates/entity/` | SeaORM entities (one file per table) + `enums.rs` |
| `crates/migration/` | `sea-orm-migration` Migrator: a portable baseline + later migrations (sea-query builders only, no raw SQL; shared builders in `cols.rs`), append-only; `locks.rs` = the `locks` table `db::migrate` creates before migrating; 0.3.0 databases are converted once to the baseline by `docs/upgrade/0.4.0-postgres.sql` |
| `web/` | Vite + Vue 3 + TS + Tailwind + Pinia SPA (`/` portal, `/login`, `/logout`, `/device`, `/myaccount`, `/admin` at each tenant's base URL: its host, or `/realms/{slug}`; relative Vite base `./`); conventions below |
| `docs/examples/k8s.yml` | Non-authoritative Kubernetes example (ConfigMap, Deployment, Service, PDB, Ingress for apex + `*.` wildcard); used by no real deployment; the real ones are chart `oauth` in the deploy repo `Sourcelab/deploy` (Argo CD). Requirements every deployment must meet: [docs/deploy.md](../docs/deploy.md#deployment-requirements) |
| `.github/workflows/ci.yml` | `gate` (`make lint` + `make test` minus the SQLite and MySQL runs + `make web-build`), `sqlite` (`make test-integration-sqlite`) and `mysql` (`make test-integration-mysql`) in parallel, and `docker` (build only) on PR, push to `main` and `v*` tags; `publish` pushes to GHCR (`:main` + `:sha-<short>` + `:main-<YYYYMMDDHHmmss>` (commit time, UTC) from `main`, `:X.Y.Z` from `vX.Y.Z`, which must equal the workspace version, be on `main` and not be in GHCR yet; releases build without cache). CI never deploys: Argo CD (`Sourcelab/deploy`, chart `oauth`) rolls test.oauth.cz to the newest `main-*` and oauth.cz to the newest `X.Y.Z`. Actions pinned by SHA. Environments, release procedure: [docs/deploy.md](../docs/deploy.md) |

## Commands (always via make; `CARGO_BUILD_JOBS=4` is exported)

| Target | Does |
|---|---|
| `make dev-db` | Postgres 17 + Mailpit (SMTP :1025, inbox http://localhost:8025) via docker compose (creds in `.env.example`) |
| `make run` | `oauth serve`, loads `.env` |
| `make web-dev` | Vite dev server on `*.localhost:5173` proxying to :8080 with `Host` kept (needs `PUBLIC_URL=http://localhost:5173`, the `.env.example` default); open `http://system.localhost:5173/admin` (`system` = `SYSTEM_TENANT_SLUG`) |
| `make build` / `make web-build` | release binary + SPA / SPA only (then reruns `web/csp.test.ts` on the built `dist/index.html`) |
| `make lint` | `lint-rust` (`cargo fmt --check`, clippy `-D warnings`) + `lint-web` (eslint, vue-tsc) |
| `make fmt` | `cargo fmt` |
| `make test` | `test-unit` + `test-integration` + `test-integration-sqlite` + `test-integration-mysql` + `web-test` |
| `make test-unit` | `cargo test --workspace --lib --bins` |
| `make test-integration` | `cargo test --workspace --test '*'`: one fresh database per test on `TEST_DATABASE_URL` (default the local `postgres://postgres@localhost:5432/postgres`: a TCP superuser URL, Postgres ≥ 17; dropped after the test); `TEST_DATABASE_URL=` (empty) → testcontainers Postgres 17 (Docker; what CI runs) |
| `make test-integration-sqlite` | the same suite with `TEST_BACKEND=sqlite`: one SQLite file per test under `target/it-sqlite/` (removed after the test) |
| `make test-integration-mysql` | the same suite with `TEST_BACKEND=mysql`: a database per test on `TEST_MYSQL_URL` if set, else on a throwaway `mysql:8.4` container (RAM-backed, `--sql-mode` = `MYSQL_SQL_MODE`) the target starts and stops. Tests that can't apply to a backend start with `common::require_backend!(Postgres \| MySql, reason)` — the ONE skip mechanism, keep its uses minimal and backend-specific |
| `make test-db-clean` | drop `oauth_it_*` databases and roles that killed test runs left on `TEST_DATABASE_URL` — only while no tests run (it drops live ones too) |
| `make docker` | build image (`IMAGE=` to override tag), `GIT_SHA` build arg = the checkout's HEAD |
| `make bootstrap ADMIN_EMAIL=… [DISPLAY_NAME=name] [RESET=1] [TENANT=slug [TENANT_NAME=name] [TENANT_PLACEMENT=subdomain\|apex_realm\|custom\|custom_realm [TENANT_HOST=host]]] [PROVISIONING_APP=id [PROVISIONING_ROLE=read\|read-write] [ROTATE=1] [ADOPT=1]] [OUTPUT=json]` | migrate, then create the system tenant (`SYSTEM_TENANT_SLUG`, or `TENANT`, named `TENANT_NAME` and placed `TENANT_PLACEMENT` on `TENANT_HOST` (custom placements only; default `subdomain`; another placement or host than an existing tenant's → refused) when created) + Global Admin (named `DISPLAY_NAME` when created) and / or a client-credentials app holding a management API role (idempotent; `RESET=1` issues a new one-time password, `ROTATE=1` a new client secret; either is printed once; `ADOPT=1` takes over an existing app that holds no provisioning role; `OUTPUT=json`: exactly one JSON object on stdout, logs on stderr, nothing on stdout on failure — [docs/provisioning.md](../docs/provisioning.md#--output-json)) |
| `make apply FILE=tenant.yaml [DRY_RUN=1]` | `oauth apply`: declarative tenant state in one transaction ([docs/provisioning.md](../docs/provisioning.md)); `DRY_RUN=1` prints the diff and rolls back |
| `make telegram-webhook` | `oauth telegram set-webhook`: register `{PUBLIC_URL}/telegram/webhook` + secret with the bot (loads `.env`) |

Toolchains are pinned: `rust-toolchain.toml` (1.99.0) and `.nvmrc` (22). CI reads
both; bump them deliberately and together with any lint fallout.

## Environment

See `.env.example` (authoritative, commented). Required: `DATABASE_URL`
(scheme picks the backend: `postgres://…`, `mysql://…` — MySQL ≥ 8.0, a
`utf8mb4_0900_bin` database and `TIME_TRUNCATE_FRACTIONAL` in `sql_mode`,
checked at connect ([docs/deploy.md](../docs/deploy.md#mysql)) — or
`sqlite:///path/oauth.db` — SQLite is single-instance only, [docs/deploy.md](../docs/deploy.md#deployment-requirements)),
`PUBLIC_URL`, `OAUTH_MASTER_KEY` (32 bytes base64). Optional with defaults:
`LISTEN_ADDR` (0.0.0.0:8080), `METRICS_ADDR` (0.0.0.0:9090), `LOG_FORMAT`
(text|json), `RUST_LOG`, `KEY_ROTATION_DAYS` (90), `KEY_PREPUBLISH_HOURS` (48),
`SESSION_TTL_HOURS` (24), `WEB_DIST_DIR` (web/dist), `COOKIE_SECURE` (true;
`false` only with an `http://` `PUBLIC_URL`), `TRUSTED_PROXY_HEADER` (unset),
`SYSTEM_TENANT_SLUG` (system), `SYSTEM_TENANT_RENAME` (0; `1` lets startup
rename a stored system tenant to a changed slug — new issuer, see
[docs/deploy.md](../docs/deploy.md#system-tenant-slug)), `APEX_TENANT`
(unset; adopted once at startup as the stored `apex` tenant, then ignored —
[docs/deploy.md](../docs/deploy.md#apex-tenant)),
`SMTP_URL` + `SMTP_FROM` (both or neither; unset hides every email feature —
[docs/email.md](../docs/email.md)). `SMTP_URL` is a secret, `SMTP_FROM`
plain config. `TELEGRAM_BOT_TOKEN` + `TELEGRAM_WEBHOOK_SECRET` (secret) +
`TELEGRAM_BOT_USERNAME` (config): all three or none, unset hides every
Telegram feature; `TELEGRAM_API_URL` (https://api.telegram.org; http only to
loopback) — [docs/telegram.md](../docs/telegram.md).
Login API contract for the SPA: [docs/api/authn.md](../docs/api/authn.md); management API:
[docs/api/management.md](../docs/api/management.md) (+ [me.md](../docs/api/me.md), [applications.md](../docs/api/applications.md), [identity_providers.md](../docs/api/identity_providers.md)). Env vars are parsed and validated in
`crates/server/src/config/` (`env.rs`, `smtp.rs`, `telegram.rs`, `public_url.rs`); adding a var means updating `.env.example`,
the Secret / config table in `docs/deploy.md`, the example `docs/examples/k8s.yml` and this list.

## Conventions

- Errors: `anyhow` + `.context()` in CLI/startup code; HTTP handlers return
  `AppResult<T>` (`error.rs`). DB/internal errors are logged, never sent to clients.
- No `unwrap`/`expect`/`panic!`/indexing outside tests (`clippy::{unwrap_used,
  expect_used, panic, indexing_slicing}` are on workspace-wide; the integration test
  binary (`tests/it/main.rs`) allows them at crate level).
- Migrations are append-only and run on startup, all pending ones in ONE
  transaction holding the `migrations` named lock (`db::locks`; `db::migrate`
  creates the `locks` table itself first, outside any migration) — so they
  must be transaction-safe (no `CREATE INDEX CONCURRENTLY`). They are dialect-neutral
  (rules in `crates/migration/src/lib.rs`): `SchemaManager` / sea-query
  builders only — no `execute_unprepared`, `Expr::cust` or `Statement` — and
  only types, CHECKs and keys Postgres, MySQL 8 and SQLite all support. The
  baseline `m20261205_000001_baseline` holds the schema up to 0.4.0; a change
  is a new migration. `db::migrate` / `ensure_migrated` refuse a 0.3.0
  database (its `seaql_migrations` lists `migration::LEGACY_MIGRATIONS`)
  until it was converted ([docs/deploy.md](../docs/deploy.md#upgrading-to-040)).
- No hand-written SQL in the server either: sea-orm / sea-query builders
  only (no `execute_unprepared`, `Statement`, `*_raw`, `Expr::cust`, no
  Postgres functions or operators like `ILIKE`, `= ANY`, `->>`; JSON columns
  are filtered in Rust after a narrower query; recursive walks are sea-query
  `WithClause` CTEs; a subquery reading the table its UPDATE / DELETE writes
  goes through `db::materialized`). Row locks only through `db::lock`
  (`.lock_rows(conn.get_database_backend(), RowLock::…)`; the strengths below
  are their Postgres names, `RowLock::lock_type` maps them per backend) —
  never `lock_exclusive` / `lock_shared` / `.lock(LockType…)`. Serializing
  something that has no row is a named lock (`db::locks::take` / `try_take`,
  a `locks` row `FOR UPDATE` [`SKIP LOCKED`], transaction-scoped; per tenant
  via `locks::per_tenant`), never an advisory lock. Rationale and the list of
  names: [docs/architecture.md](../docs/architecture.md#locks-dblock-dblocks).
- Backends: Postgres, MySQL 8 and SQLite (`db::backend`, `db::mysql`; keep
  code backend-neutral, never `DbBackend::Postgres`-only). Start transactions
  ONLY with `db::begin` (`BEGIN IMMEDIATE` on SQLite: writers serialized,
  no read-then-write deadlock; `READ COMMITTED` on MySQL; `clippy.toml` disallows
  `TransactionTrait::begin` / `transaction`); `db::begin_guard` only for a
  job transaction holding nothing but a leader lock while others do the
  work. Inside a transaction never write through another connection (`db`
  instead of `txn`): on SQLite it waits for the transaction's own lock. On
  SQLite `try_take` always succeeds (single instance). Time in SQL is
  `db::now(conn)` (never `Expr::current_timestamp()`: SQLite stores
  timestamps as text in another format); a timestamp compared or ordered in
  SQL is always written by the application, never left to its default.
  Constraint errors via `db::errors` (`violates_unique(&err, &UniqueKey)`,
  `violates_foreign_key`, `violates_any_unique`); a new 409-mapped key gets a
  `UniqueKey` const matching its migration. SQLite's `LOWER` / `LIKE` fold
  ASCII only (search is case-sensitive for non-ASCII there).
  MySQL has no `RETURNING`: never `exec_with_returning` on an UPDATE /
  DELETE (single-use values: read, then a conditional DELETE / UPDATE by id,
  `rows_affected == 1` wins); "insert unless present, did it?" is
  `db::insert_absent` (not `on_conflict … do_nothing`, whose MySQL stand-in
  reports a row either way); no conditional upsert (`action_and_where` is
  dropped by MySQL's `ON DUPLICATE KEY UPDATE`). MySQL stores whole seconds:
  compare a stored time for equality only with one read back. A lock over a
  tenant's rows that FK checks may meet lists the ids, then locks by
  primary key ([docs/architecture.md](../docs/architecture.md#locks-dblock-dblocks)).
  Migrations on MySQL run outside a transaction under a guard holding the
  lock (DDL commits implicitly): a failed one isn't rolled back.
- Metric labels must stay bounded (route templates, fixed enums) — never raw
  paths, tenant slugs, methods or user input.
- Build identity (`build_info`): `crates/server/build.rs` bakes the commit from
  `GIT_SHA` (CI's docker build arg; the image context has no `.git`), else
  `git rev-parse`, else `unknown` — only 12 hex digits or `unknown` get through.
  It reruns when HEAD moves (`build/git.rs::watched`: `HEAD`, `packed-refs`,
  reflog `logs/HEAD`, loose branch ref — the reflog covers packed branches).
  It surfaces in `oauth --version`, the `serve` startup log, the
  `oauth_build_info{version,commit}` metric and the SPA footer via the
  `oauth-build` `<meta>` `spa` writes ([docs/deploy.md](../docs/deploy.md#build-version-and-commit)).
- Every table except `tenants` carries `tenant_id`; children reference parents
  via composite `(tenant_id, id)` FKs so cross-tenant links are impossible.
  Secrets/tokens/codes are stored as SHA-256 hashes and compared in constant
  time; reversible secrets (signing keys, TOTP) are AES-256-GCM sealed with
  `OAUTH_MASTER_KEY` and an AAD binding them to their row (`keys::wrap`).
- Schema: enums are a bounded string + `CHECK (col IN (…))` (not native enum
  types); PKs are app-generated UUIDv7 (`Uuid::now_v7()`); timestamps
  `timestamptz`; keyed / indexed strings are `string_len(n)`. String lists
  are JSON arrays: entity type `entity::StringList` (derefs to
  `Vec<String>`; `Set(vec.into())`), searched in Rust after a narrower query,
  never with SQL array / JSON operators. Keep every rule the schema can
  enforce portably in it (comparisons, `IN` lists, NULL combinations,
  `CHAR_LENGTH`); formats (regexes), JSON list sizes / contents, byte
  lengths and the `api://` rule are the application's validators
  (`api::validate`, `directory`, …), so a new write path must call them —
  `tests/it/app_invariants.rs` checks each on every path. Case-insensitive uniqueness is a stored key
  column (`users.email_key`, `groups.display_name_key` = `entity::fold::key`,
  filled by the entity's `before_save`: write users / groups only through
  `ActiveModel::insert` / `update`, never `Entity::insert` / `update_many`
  on those columns) and lookups compare the key. "At most one" rows use a
  nullable slot column under a UNIQUE + CHECK (`tenants.system_slot`,
  `signing_keys.slot` = `KeyStatus::slot`, `consent_grants.admin_grant` =
  `consent::admin_grant`, `tenants.apex_slot` / `custom_slot` =
  `TenantPlacement::apex_slot` / `custom_slot` — those two without the tying
  CHECK, which can't be added to an existing table portably): set it wherever
  the source column is written.
  Rationale in `crates/migration/src/lib.rs`.
- Service code (`directory`, `keys`) is plain async functions over
  `ConnectionTrait` / `TransactionTrait`; `directory` returns the typed
  `DirectoryError` (→ `AppError`: 400 / 409 / 404 / 500).
- Tenancy follows the tenant's stored placement (`tenants.placement`, fixed at
  creation; `entity::enums::TenantPlacement`): a `subdomain` tenant `t` lives at
  `t.{PUBLIC_URL host}[:port]`, the `apex` tenant only on the apex (its subdomain
  → 404), an `apex_realm` tenant `t` only at `{PUBLIC_URL}/realms/t`, a `custom`
  tenant only at the root of its `tenants.host`, a `custom_realm` tenant `t` only at
  `{host}/realms/t` (tenants API `placement` + `host` / bootstrap `--tenant-placement`
  + `--tenant-host` create all four, `directory::CREATABLE_PLACEMENTS`; placement
  and host go through `directory::TenantAddress::new`; the host rule is
  `PublicUrl::check_custom_host` — lower-case DNS name, no port, not the apex nor
  under it — shared with `host_kind`'s `HostKind::Custom`, so a stored host is
  exactly one requests can reach while `PUBLIC_URL` is unchanged; a changed one
  is re-checked by `directory::host_still_valid` (startup, re-enable, tenancy); a second `custom` tenant on a host → 409 via
  `db::errors::TENANTS_CUSTOM_SLOT`; no ownership proof, DNS / TLS / ingress are
  ops' job, [docs/deploy.md](../docs/deploy.md#custom-domains)). Realm paths are stripped before routing
  (`tenancy::realm::strip` wraps the whole router; a `RealmPath` extension
  carries the slug to `resolve_host`), so a realm tenant runs exactly the host
  routes: never register a route under `/realms/`, never read the realm from
  the path; the `Tenant` extractor carries `base_url()` / `base_path()`. A host
  serves its root tenant and its realm tenants side by side; unknown /
  disabled realms and `/realms/…` on a tenant host → 404; the probes and the
  webhook are never served under a realm. Scheme and port always follow `PUBLIC_URL` (an origin, no path).
  Derive everything from the tenant row, never from `public_url` + slug:
  `Config::tenant_base_url` (= `issuer`; origin + `/realms/{slug}` for realm
  placements) for the issuer and every URL handed out (SPA pages, email links,
  built-in / federation redirect URIs, device verification URI), `tenant_origin`
  for the CSRF / CORS / WebAuthn origin, `tenant_rp_id` for the RP ID,
  `tenant_base_path` for the base URL's path (`config::address` is the one derivation; `system_tenant_base_url` for the
  always-`subdomain` system tenant). `apex_slot` / `custom_slot` are set
  wherever `placement` is written (`TenantPlacement::apex_slot` /
  `custom_slot`). The SPA learns its tenant and base URL from the
  `oauth-tenant` / `oauth-tenant-base` `<meta>`s `spa` writes into `index.html`
  (`web/src/lib/base.ts`: router base, OIDC authority, every `request` path),
  other tenants' addresses from the Tenant `base_url` (`origin` = the browser
  origin, shared by realm tenants). `tenancy::resolve_host` gates every route but `/healthz` / `/readyz`
  (authority = absolute-form / `:authority` first, then `Host`, RFC 9112 §3.2.2;
  several `Host` headers → 400; default port normalised; unknown / disabled /
  other-port / nested hosts, tenants with a now-invalid slug or custom host and regular
  tenants on a retired system tenant slug → 404; apex →
  the `apex` tenant, or without one `/` → system admin portal; a custom host →
  its `custom` tenant (exact, case-folded, `PUBLIC_URL`'s port), else 404; `/telegram/webhook`
  is apex-only and never a tenant route); never read `X-Forwarded-Host` / `Forwarded`. Startup
  (`db::migrate_and_reconcile`) first reconciles the system tenant's slug with
  `config.system_tenant_slug` (`directory::reconcile_system_slug`: mismatch →
  refuse, or rename with `SYSTEM_TENANT_RENAME=1`, retiring the old slug in
  `retired_tenant_slugs`), then refuses enabled tenants whose slug fails
  `slug::validate` or is retired (`directory::invalid_enabled_slugs`) or whose
  custom host is now `PUBLIC_URL`'s host or under it
  (`directory::invalid_enabled_hosts`; re-enabling one through the tenants API
  is a 400), then adopts `APEX_TENANT` once
  (`directory::adopt_apex_tenant`: no `apex` tenant stored → the named one,
  which must exist, be enabled, regular and `subdomain`, becomes it; naming
  another than the stored one → refuse; else a warning that it is ignored;
  the tenants API refuses disabling the `apex` tenant, 403). Never hard-code `system`: use
  `config.system_tenant_slug` or the tenant's `is_system` (SPA:
  `me.tenant_is_system`). Routes have no tenant
  segment; take the `Tenant` extractor. Built-in SPA redirect URIs derive from
  `tenant_base_url`; `builtin_apps::reconcile_all` rewrites them at startup.
- Tenant slugs are DNS labels: `^[a-z0-9][a-z0-9-]{1,62}$` (`slug::validate_format`), plus
  (`slug::validate`) no trailing `-` and no `--` as characters 3–4 (`xn--`),
  minus `directory::slug::RESERVED_SLUGS` (service host names like `www`,
  `mail`, `api`, and `system`) and the configured system slug
  (`slug::validate(slug, &config.system_tenant_slug)`; `slug::validate_system`
  checks `SYSTEM_TENANT_SLUG` itself) and every slug the system tenant was
  renamed away from (`directory::ensure_slug_not_retired`, a DB lookup: call it
  wherever a regular tenant takes or re-takes a slug; `tenancy` filters with
  `directory::servable_tenant`). Older tenants may violate the newer rules:
  startup refuses any such tenant that is enabled, and re-enabling one through
  `PATCH /api/v1/tenants/{slug}` is a 400.
- Application crypto goes through one provider: AWS-LC via `aws-lc-rs` for key
  generation, AES-256-GCM, SHA-256 and randomness, and as `jsonwebtoken`'s
  backend (`aws_lc_rs` + `use_pem`). (`ring` is still linked transitively by
  sqlx's rustls for DB TLS — not used by our code.) Don't add `rsa` /
  `p256` / `aes-gcm` / `rand` (the `rsa` crate has RUSTSEC-2023-0071); `cargo tree -i rsa` and `cargo tree -i openssl-sys` must find nothing
  (WebAuthn is our own verifier, `webauthn`: AWS-LC + `ciborium`, no webauthn-rs; the
  Telegram client is reqwest `rustls-no-provider` handed an explicit AWS-LC
  `ClientConfig` with webpki roots — no native-tls). Only
  `argon2` (password hashing) sits outside it and is built with opt-level 3
  in dev so tests stay fast. Building `aws-lc-sys` needs a C compiler (no
  cmake).
- Never derive `Debug` on anything holding secret material: entities with
  hashes / sealed keys and `bootstrap::OneTimePassword` hand-write a
  redacting `Debug`. SeaORM still derives `Debug` on every `ActiveModel`, so
  never log (`?`/`{:?}`) an `ActiveModel` of `users`, `user_totp`,
  `user_recovery_codes`, `client_secrets`, `signing_keys`, `sessions`,
  `authorization_codes`, `refresh_tokens`, `opaque_access_tokens`, `outbox`,
  `email_tokens`, `known_devices`, `webauthn_challenges`, `telegram_links`,
  `telegram_link_codes`, `telegram_otps`, `identity_providers`,
  `user_identities`, `federation_states` or `device_authorizations` (nor a `mail::Email`'s body, nor
  a `login_transactions` row's `pending_identity`).
  Never log a Bot API URL or a reqwest error's text (the URL carries the bot
  token: `telegram::api` logs error kinds only), a chat id or a message text. `webauthn_credentials` holds only public keys and credential ids, so
  its `Debug` is derived.
- Federation (`federation/`, [docs/federation.md](../docs/federation.md)):
  outbound HTTP only through `http::client` (no redirects, no proxy,
  timeouts) and `http::read_capped`; provider URLs pass `federation::urls`
  (https, loopback http only with `idp_allow_http_loopback`) and the
  federation client resolves through `federation::resolve::PublicOnly`
  (no private / loopback / link-local destinations outside dev). Per-`kind`
  rules (Google `hd`, Entra `tid` / `{tenantid}` issuer / `xms_edov`,
  `trust_upstream_email`) live in `federation::kinds`, the GitHub OAuth2
  adapter (no ID token: `/user` + verified primary of `/user/emails`) in
  `federation::github`; `kind` is fixed at creation. Changing an
  IdP's `issuer`, `client_id` or `discovery_url` (a repoint) unlinks all its
  identities (`identities::unlink_all`), bumps its `generation` and (issuer /
  discovery URL) drops the stored secret, in one transaction holding the row
  `FOR UPDATE`; anything writing on behalf of an upstream identity takes the
  row `FOR SHARE` via `idps::lock_current` at the verified generation. Never log
  upstream codes, tokens, ID tokens, states, nonces, PKCE verifiers, client
  secrets or the upstream authorization URL; failures are a fixed
  `federation::Failure` reason (audit `details.reason`), the user sees
  `upstream_failed`. Never link an account by email; JIT refuses an email
  that belongs to a user. The client secret is write-only (`has_secret`).
  The last-sign-in-method rule is `federation::identities::Methods` —
  anything removing a password, passkey or identity goes through it.
  Group mappings (`federation::group_map`): a sign-in only adds / removes
  `group_members` rows carrying its own `idp_id` (never `manual` ones), in
  its writing transaction under `lock_current`; mapping writes lock the IdP
  `FOR UPDATE`; repoint, IdP delete and unlink call `group_map::drop_owned`
  (audits each removed membership). Stage `link` applies the claim values
  parked with the identity (`Pending.mapped`); a mapping on a claim the
  token wasn't read for leaves its group to the next sign-in.
- Device code grant (`device_flow`, `oidc::device_authorization` /
  `device_grant`, `authn::device_code`; [docs/device_code.md](../docs/device_code.md)):
  the browser side is an ordinary login transaction whose `AuthRequest.device`
  names the row; it always stops at the consent step (a phished user code
  must never approve silently) and ends on `/device`, never at a client
  redirect URI. Polls and redemption hold the row `FOR UPDATE`; the decision
  is a CAS on `pending`. Toggling `device_code_enabled` is a credential
  change (`ensure_may_manage_credentials`).
- MFA policy (`authn::mfa_policy`, [docs/authn.md](../docs/authn.md#mfa-policy)): tenant
  `optional|required`, app `inherit|required` (only tightens; client and requested resource
  both count). Every sign-in completes through `complete::proceed` (which routes a non-MFA
  sign-in to `mfa` / `mfa_enroll`) and every session reuse checks `mfa_policy::step_up` —
  never issue a code around them. `acr: "mfa"` is derived from `amr` in `tokens::claims`.
- Back-Channel Logout (`backchannel`, [docs/backchannel_logout.md](../docs/backchannel_logout.md)):
  anything deleting sessions calls `backchannel::queue` first, on the same
  transaction (`directory::revoke_credentials` does it for its callers);
  delegated issuance records its client (`record_client`, before inserting
  any token bound to the session; the code grant refuses a code whose session
  ended). Global lock order: IdP → user → application → consent / session →
  tokens. Take the user with `backchannel::lock_user` (`record_client` does)
  before locking a session or a row that inserts referencing the user —
  never after — and issue nothing unless it returns `UserLock::Active` (a
  `disabled` read before the lock is stale). Then the client and resource
  apps with `backchannel::lock_apps` (`FOR KEY SHARE`, id order; every
  grant, login completion, the admin consent grant) before any login
  transaction, consent, code, device request, `session_clients` or token row: deleting
  an app cascades to those, and an `ON CONFLICT DO NOTHING` insert runs no
  FK check. App writers lock it `FOR NO KEY UPDATE` (`app_rules::lock_app`;
  no conflict with key-share), deleting it or changing `client_id` /
  `identifier_uri` takes `FOR UPDATE`; `oauth apply` takes every user lock
  (the users and groups the file refers to `FOR KEY SHARE`, id order:
  `users::lock_referenced` / `groups::lock_referenced`), then every app lock
  (`provision::app_locks::lock`, which also takes `FOR KEY SHARE` on apps the
  file only references), before its first app, consent, session or token
  write and before `grant_locks::lock` — otherwise a later insert's FK check
  would lock those parents after the grant locks are held
  (`app_locks::relock` refuses an app it didn't lock). Consent before
  tokens: a multi-resource refresh holds its consent rows `FOR SHARE` (id
  order) before its token row, so a writer finishes every consent write
  before it revokes a token it doesn't hold through a user lock (scope deletion rewrites the grants in id order first, then
  `revoke_by_scope`; apply locks every grant it may write up front in one
  `ORDER BY id FOR UPDATE` (`provision::grant_locks`), then defers scope and
  admin consent revocations to `provision::consents::revoke_tokens`, after
  its last consent write). Each outbox channel has its own leader lock (`jobs::outbox::policy`).
  Delivery is an
  outbox `Courier` (`channel = backchannel`) through `http::client` +
  `federation::urls` / `resolve::PublicOnly`; never log a logout token or an
  RP endpoint URL.
- Bearer values (cookies, codes, tokens) come from `secret::random_token`
  and are stored only as `secret::hash`; unguessable handles from
  `secret::random_uuid` (not UUIDv7).
- Client secrets are verified only by `oidc::client_auth::authenticate`
  (token, revoke, introspect, devicecode): it runs the failure-only
  `oidc::client_limit` bucket (client_id + IP) before the lookup, so a new
  back-channel endpoint must authenticate through it, never on its own.
- Protocol errors: `oidc::error::OAuthError` (RFC 6749 JSON); login API:
  `authn::AuthnError`. Never redirect to a `redirect_uri` before it matched
  the client's registration.
- Background work goes in `jobs` behind `jobs::try_lock` (per-run
  named lock `FOR UPDATE SKIP LOCKED`) so replicas never double-run it.
- Nested groups (`directory::nesting`, `group_nestings`): membership is
  transitive everywhere it counts — resolve a user's groups only through
  `nesting::user_groups` (= `tokens::principal::user_groups`, one recursive
  CTE), never by reading `group_members` alone. Edges are added only via
  `nesting::insert_edge` (cycle + depth ≤ `MAX_DEPTH` 8 check) while holding
  `nesting::lock` (per-tenant `group-nesting:` named lock), taken
  before any row lock of the transaction (apply: right after its own
  `apply:` lock, only when the file lists a member group); removals need no
  lock. Federation group mappings never write edges.
- Apps with `assignment_required` serve only principals holding one of
  their roles (`oidc::assignment`): authorize (after sign-in, before
  consent) → `access_denied`; every grant minting delegated tokens calls
  `oidc::token::ensure_assigned` and `client_credentials` calls
  `assignment::app_may_use` → `invalid_grant`. A new grant (device code)
  must do the same.
- Resource apps must not expose scope values named like OIDC scopes
  (`openid profile email offline_access groups roles`, any case) or `.default`: stored
  grants keep both in one list (`oidc::scope::split_stored`);
  `api::validate::scope_value` rejects them.
- `identifier_uri` `api://X` is only valid when X is the app's own
  `client_id` (immutable after creation); `api::validate::identifier_uri`
  checks it on every write (400) and rejects a non-lowercase `api://` scheme.
- Management API (`api`, contract [docs/api/management.md](../docs/api/management.md)):
  handlers take the `api::Caller` extractor (bearer token of the host's
  tenant for its `management-api`; `api::auth::SystemAdmin` for
  `/api/v1/tenants`, system host only), call `caller.require(Area, Access)`
  (matrix in `authz`) first, run the mutation in ONE transaction and record
  its audit event on that transaction (`caller.audit(&txn, …)`). Objects of
  other tenants are 404 (always filter by `caller.tenant_id()`); body-named
  objects that don't exist are 400 (`guard::referenced`). Lists paginate
  with `page::fetch` (UUIDv7 keyset). PATCH applies, audits and rule-checks
  only values that actually change (clients echo unchanged fields): most
  handlers use `api::set_changed`, `users.rs` / `groups.rs` compare against
  the loaded row directly. Changing a user goes through
  `guard::ensure_can_modify_user` (exception: system-admin cross-tenant
  resets, `api::tenant_users`, skip it — the system GlobalAdmin outranks
  tenant roles); removing a GlobalAdmin's effect through
  `guard::ensure_not_last_global_admin`. App writes go through
  `app_rules` (`writable_app`, `ensure_may_manage_credentials` for secrets
  and redirect URIs, lifetime caps, per-app caps). Authorization
  (`caller.require…`) comes before validation and before `BEGIN`.
  Never trust authorization data frozen in a token: app-only roles and the
  delegated session are re-read per call (`api::auth`).
- Passkeys ([docs/passkeys.md](../docs/passkeys.md)): RP ID = tenant host without
  port (`config.tenant_rp_id(tenant)`), origin = `config.tenant_origin(tenant)` exactly, UP + UV required,
  `attStmt` never trusted. Untrusted CBOR / JSON is size-bounded before
  parsing and must never panic. Challenges (`passkey::challenge`) are
  consumed first, before anything else is verified (read, then a
  conditional `DELETE` by id: only `rows_affected == 1` wins); the
  counter is re-checked in the UPDATE that stores it. A user without a
  password keeps their last passkey (`passkey::store::remove`, under the
  user's row lock). Sensitive `me` calls take `api::reauth::ReauthBody`
  (password OR passkey), never a bare password.
- Audit: event types are the closed `audit::EventType` enum (add a variant,
  never a free string); `details` carry ids, names and changed field names
  only — never passwords, secrets, codes or tokens.
- Email: never send inline — render a `mail::templates` message and queue it
  with `mail::outbox::enqueue` / `mail::links::send` / `notify::event` on the
  action's own transaction; `jobs::outbox` delivers. Never log a body,
  recipient or link token. Link tokens are consumed via `mail::tokens::consume`
  (atomic, tenant-scoped); anything wrong with one is the same `invalid_token`.
  Public flows must not reveal whether an address exists (same status, body,
  rate-limit buckets keyed by address, not account).
- Rate limits (`authn::rate_limit`, [docs/authn.md](../docs/authn.md)): every
  window reads its time from `AppState::rate_clock` (`rate_limit::Clock`: wall
  clock in production, pinned in integration tests); always pass
  `state.rate_clock.now()`, never `Utc::now()`, to `rate_limit::hit`.
- Telegram (`telegram`, [docs/telegram.md](../docs/telegram.md)): notices go
  through the outbox like email (`channel = telegram`, recipient = user id,
  chat looked up at send time; delivery = a `jobs::outbox::Courier`); only
  sign-in codes are sent inline (a login waits). The webhook lives on the apex
  only (`tenancy::resolve_host`), checks the secret token in constant time,
  acts only on private chats, answers 200 for anything authenticated and
  replies in its response body (never waits on the Bot API). "Has Telegram
  as a factor" comes from the link row alone (fail closed without a bot);
  whether the bot exists is `state.telegram` / `config.telegram`, which
  `AppState::new` keeps in agreement.
- Cookies are host-only and `__Host-` prefixed (`__Host-oauth_sid`,
  `__Host-oauth_tx`, `__Host-oauth_dev`, `Path=/`) — never add a `Domain` (it would share them
  across tenant hosts) or a narrower `Path`. Realm tenants share their host's
  jar, so `authn::cookie::name` appends `_{slug}` for them
  (`__Host-oauth_sid_{slug}`, …); always build / read cookies through
  `authn::cookie` with the tenant. The login API / logout POST
  CSRF check wants `Origin` = the tenant's origin (a realm tenant's = its
  host's), which stops other origins but not one realm tenant's page acting
  on another. Realm tenants share the passkey RP ID and the origin of their
  host (`sessionStorage`; same-origin script passes another realm's CSRF check
  with its cookie attached — accepted, [docs/deploy.md](../docs/deploy.md#realm-tenants-isolation));
  host placement is the strong-isolation option.
- CORS (`cors`, [cors.md](../docs/cors.md)) only on discovery,
  JWKS, token, revoke and userinfo — never on the login / management APIs.
  An app's allowed origins = `web_origins` ∪ (public clients) its redirect
  URIs' origins (`entity::origins::effective_origins`, the one derivation),
  indexed in `application_origins`: `applications`' `after_save` rewrites an
  app's rows on its transaction, so write apps only through
  `ActiveModel::insert` / `update` (never `Entity::insert` / `update_many` on
  `client_type`, `redirect_uris`, `web_origins`, `allow_localhost_redirect`);
  `tenant_allows` looks the origin up, then checks `cors::allows` on the
  matched apps. Token / revoke echo only an origin of
  the client named in the request; always `Vary: Origin`, never
  `Allow-Credentials`.
- Writes that must be atomic with token issuance (code consume, refresh
  rotation, login completion) run in one DB transaction; keep new service
  code generic over `ConnectionTrait` so it can join one.
- `oauth apply` (`provision`) reuses the management API's validators and
  write helpers (`pub(crate)` in `api::*`) — never a second copy of a rule;
  a new API setting / rule must reach apply through them. It marks what it
  creates or adopts `managed` and deletes only managed rows its file no
  longer declares; it audits as `Actor::Apply`. Secrets never come from the
  file (`*_env` references, read only on create — except an application's
  `client_secret_env`, read on every run: its value replaces or adopts the
  app's `managed` client secret, never an unmanaged one — names restricted to
  `provision::spec::ENV_PREFIX` = `OAUTH_APPLY_`; never give a server env
  var that prefix). It locks all the tenant's IdPs (`provision::idps::lock_all`)
  right after its `apply:` lock, before any user (IdP → user); a new step
  must not lock an IdP later, and re-locking one goes through
  `idps::relock` (refuses an IdP `lock_all` didn't lock).
- Never log request query strings (they carry codes / hints / tx ids);
  `app::request_span` logs the route template (for realm requests the
  stripped one).
- Each file ≤ 400 lines. Backend changes ship with unit tests (`#[cfg(test)]`)
  and integration tests (`crates/server/tests/it/`: ONE test binary, each file a module listed in `main.rs`; in-process router + a per-test database, `common::start_db` on `TEST_BACKEND`; `common::start_sqlite` / `Fixture::sqlite` for SQLite-specific tests). Test fixtures use builders / entities too (`common::rows` for expiring / backdating rows: bound values, never `now()`), so every test runs on both backends; raw SQL only where a test must bypass the application (schema constraints, fault injection — written for both backends) or inspects Postgres catalogs.
- Branches `feat/m1a-*` / `feat/m1b-*` / `feat/m2-*` per roadmap step, ff-only onto `main`; `make lint` and
  `make test` green before push.

## Frontend conventions (`web/`)

Layout: `src/api/` (HTTP), `src/auth/oidc.ts` (UserManager settings, `SPA_SCOPE`),
`src/stores/` (Pinia: `auth`, `tenant`, `application`), `src/composables/`
(`usePagedList`, `useAction`, `usePrincipalNames`), `src/components/` (shared UI),
`src/areas/{portal,login,email,logout,device,myaccount,admin}/` (pages; `portal` = `/`; admin split into
`users/ groups/ apps/ access/ federation/`), `src/router/` (`admin.ts` = admin child routes),
`src/lib/format.ts` (pure helpers), `src/lib/navigate.ts` (full-page navigation, mocked in
tests), `src/test/helpers.ts` (fetch / UserManager fakes, shared
fixtures like `fakeApp` / `fakeMe`: add a field there, not per test).

- All HTTP goes through `api/client.ts` (`request`, `ApiError`, `errorMessage`);
  management calls through `api/management.ts` (`authed` adds the bearer token
  from the auth store and re-authenticates on 401; `t.get/post/patch/del` take
  paths relative to `/api/v1/` of the page's tenant (`apiPath`), ``p`…` `` escapes path segments).
  `request` puts every absolute path under the tenant's base path (`lib/base`
  `underBase`: `/realms/{slug}` for a realm tenant), so callers never add it.
  The tenant comes from the `oauth-tenant` meta (`stores/tenant`; dev server:
  the first hostname label), never a route param; the OIDC authority is the
  tenant's base URL (`lib/base` `tenantBaseUrl`, meta `oauth-tenant-base`, else
  `location.origin`). One module per resource
  group; response shapes in `api/types.ts`, matching `docs/api/management.md`.
- Auth state only in `stores/auth` (one `UserManager` per area, tokens in
  `sessionStorage`, never `localStorage`; one manager per area for the page's
  lifetime; refresh only through `accessToken()`, which is single-flight — never call
  `signinSilent` elsewhere or turn on `automaticSilentRenew`: refresh tokens rotate and
  reuse revokes the family). Routes needing sign-in carry
  `meta.area`; callback routes `meta.callback`. Don't call the API from a
  template expression — wrap it in a script function.
- **Secret-once rule:** one-time passwords, client secrets and recovery codes are
  held only in the showing component's local ref and rendered with
  `SecretOnceDialog`; cleared on close; never put in Pinia, storage or logs.
- PATCH only changed fields (`stores/application.changedFields`, defence in depth: the
  server ignores unchanged values too).
- Lists use `usePagedList` + `ListShell`; errors render through `ErrorAlert`
  (hides 401, phrases 403). Hide actions the caller's directory roles
  (`auth.canWriteUsers` / `canWriteApps` / `isGlobalAdmin`) can't perform.
- Strict CSP (`headers::CONTENT_SECURITY_POLICY`, [frontend.md](../docs/frontend.md#content-security-policy)):
  no inline script / style / `on*=` in `index.html`, no `style=` / `:style` / `v-html` in
  templates (Tailwind classes only; `csp.test.ts` checks), no third-party origins, no `eval`.
  Never widen the policy with `unsafe-*`.
- Tests: vitest + jsdom + `@vue/test-utils`, colocated `*.test.ts`. Don't return a
  value from `beforeEach` (vitest runs it as a cleanup hook).
