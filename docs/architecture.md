# Architecture

## Runtime

Single binary `oauth` (crate `crates/server`):

- `oauth --version` — `oauth <version> (<commit>)` (`build_info`).
- `oauth serve` — config → tracing (startup log names version + commit) → DB pool → bind and start the HTTP
  listener (`LISTEN_ADDR`) + metrics listener (`METRICS_ADDR`) → run migrations and
  `builtin_apps::reconcile_all` → flip the `migrated` flag → start jobs. Until then `/healthz` is 200 and
  `/readyz` 503, so a replica waiting on the migration lock stays alive but out
  of the Service. A failed migration shuts both listeners down and exits
  non-zero; SIGTERM / ctrl-c drains both listeners gracefully (and rolls back an
  in-flight migration).
- `oauth telegram set-webhook` — registers `{PUBLIC_URL}/telegram/webhook` with the bot.
- `oauth bootstrap --admin-email … [--display-name …] [--reset-password]` —
  runs migrations, then (in one transaction holding the `bootstrap` named
  lock, so concurrent runs serialize) applies the system-slug rule below, creates
  the system tenant (slug `SYSTEM_TENANT_SLUG`, default `system`) if missing and the
  admin if missing, ensures the admin holds `GlobalAdmin`, and prints a
  one-time password (`must_change_password = true`) to stdout. An existing
  admin's password is only replaced with `--reset-password`. Exit 0 either way.
  `--output json` prints the report as one JSON object instead (logs to stderr;
  [provisioning.md](provisioning.md#--output-json)).
  `--tenant` / `--provisioning-app`: [provisioning.md](provisioning.md).
- `oauth apply -f tenant.yaml [--dry-run]` — declarative tenant state ([provisioning.md](provisioning.md)).

Migrations: all pending ones run in a single transaction that first takes
the `migrations` named lock (below; replicas serialize; released exactly on
commit/rollback), so they must be transaction-safe (no `CREATE INDEX CONCURRENTLY`).
The same transaction then backfills derived rows (`cors::origins::reconcile_all`:
the CORS origin index of apps written before it existed; a no-op once in line).
`serve` then, in that transaction, reconciles the system tenant's slug with `SYSTEM_TENANT_SLUG`
(`directory::reconcile_system_slug`: refuse a mismatch, or rename + audit with
`SYSTEM_TENANT_RENAME=1`, [deploy.md](deploy.md#system-tenant-slug)) before the slug and URI checks,
then refuses enabled tenants with a now-invalid or retired slug (`directory::invalid_enabled_slugs`)
or a custom host that is now `PUBLIC_URL`'s host or under it (`directory::invalid_enabled_hosts`,
[deploy.md](deploy.md#custom-domains)).

State lives only in the database (sessions, codes, login transactions, rate
limits): PostgreSQL, MySQL 8 or SQLite, picked by `DATABASE_URL`'s scheme
(`db::backend::connect`; on MySQL `db::mysql::check_server` also refuses a
database without the `utf8mb4_0900_bin` collation or a server rounding
fractional seconds, [deploy.md](deploy.md#mysql)). With Postgres or MySQL
multiple replicas are safe:
migrations serialize on the `migrations` named lock, background jobs run each
tick inside a transaction that tries their named lock (`SKIP LOCKED`) — one
replica works, the others skip. SQLite is single-instance only (below).

### Locks (`db::lock`, `db::locks`)

No SQL is written by hand: every query is a sea-orm / sea-query builder, so
the dialect is the backend's (Postgres, MySQL 8, SQLite).

- **Transactions** start only through `db::begin` (`clippy.toml` disallows
  `TransactionTrait::begin` / `transaction`): `BEGIN IMMEDIATE` on SQLite,
  `READ COMMITTED` on MySQL (set per top-level transaction, `db::Transactional`
  tells a savepoint apart: InnoDB's default `REPEATABLE READ` would hide,
  from a plain read after a lock wait, the commit the lock waited for),
  a plain `BEGIN` on Postgres. SQLite has one writer at a time; a deferred
  transaction takes the write lock only at its first write, and two that
  both read first deadlock (each holds a snapshot the other's commit
  invalidates, so one fails with `SQLITE_BUSY` instead of waiting). Taking
  the lock at `BEGIN`, writers queue in the busy handler
  (`db::backend::SQLITE_BUSY_TIMEOUT`, 10 s) before they read anything;
  reads outside a transaction never wait (WAL). The pool has several
  connections, so a transaction must never wait on a write through another
  connection (`db` instead of its `txn`) — that write would wait for the
  transaction's own lock until the timeout. `db::begin_guard` is the one
  deferred exception: a job transaction that only holds a leader lock while
  the work runs in transactions of its own (`jobs::rotation`). Connections
  run with `foreign_keys = ON` (every FK and cascade holds), WAL,
  `synchronous = NORMAL`, and create the file on first start; an in-memory
  database is refused (each pooled connection would get its own).
- **Time in SQL** is `db::now(conn)`: `CURRENT_TIMESTAMP` on Postgres, the
  application's UTC clock as a bound value on SQLite, which stores
  timestamps as RFC 3339 text that `CURRENT_TIMESTAMP`'s
  `YYYY-MM-DD HH:MM:SS` would not compare with. For the same reason a
  timestamp compared or ordered in SQL (`expires_at`, `audit_events.at`,
  `outbox.next_attempt_at`, `signing_keys.created_at`, ...) is always
  written by the application, never left to its `CURRENT_TIMESTAMP`
  default (those columns are only read back as values). MySQL keeps whole
  seconds (`TIMESTAMP`, no portable precision) and must truncate, not round
  (`TIME_TRUNCATE_FRACTIONAL`), so a stored time is never later than what
  it records; never compare a stored time for equality with one that
  wasn't read back (the outbox lease compares the row it read).
- **No `RETURNING` on MySQL.** sea-orm reads an inserted / updated row back
  by primary key there; `UPDATE` / `DELETE … RETURNING` don't exist, so a
  single-use value (passkey challenge, email link, federation state) is
  read, then deleted / updated by id under the same conditions: only the
  caller whose statement changed the row (`rows_affected == 1`; sqlx
  connects with `CLIENT_FOUND_ROWS`, so MySQL counts matched rows like the
  others) gets it. "Insert unless present, and say whether" is
  `db::insert_absent` (`ON CONFLICT DO NOTHING` elsewhere; MySQL's
  stand-in `ON DUPLICATE KEY UPDATE pk = pk` reports a row either way and
  takes no condition, so never use an upsert that must not overwrite).
- **Constraint errors** (`db::errors`): the kind from sqlx's `ErrorKind`
  (SQLSTATE on Postgres, the error number on MySQL, the extended result
  code on SQLite); the unique key a handler maps to a 409 is a `UniqueKey`
  (constraint name for Postgres, `table.name` at the end of MySQL's
  `Duplicate entry '…' for key 'users.users_tenant_email'`, table + columns
  for SQLite's `UNIQUE constraint failed: t.a, t.b`).
- **Search** (`api::search`) is `LOWER(col) LIKE` with the term folded in
  Rust. SQLite's `LOWER` and `LIKE` fold ASCII only, so there a search
  matches non-ASCII letters case-sensitively (`Ž` ≠ `ž`); uniqueness and
  lookups use the stored keys folded in Rust and are unaffected.

- **Row locks** go through ONE helper, `db::lock` (`RowLock` +
  `LockRows::lock_rows(backend, …)` / `lock_rows_skip_locked`, `db::lock::apply`
  for a bare sea-query `SELECT`). Postgres keeps all four strengths
  (`Update`, `NoKeyUpdate`, `Share`, `KeyShare` = `FOR UPDATE` / `FOR NO KEY
  UPDATE` / `FOR SHARE` / `FOR KEY SHARE`); MySQL maps `NoKeyUpdate` → update
  and `KeyShare` → share; SQLite has no row locks (a write transaction holds
  the database, so every lock is implied). The global lock order is
  unchanged: IdP → user → application → consent / session → tokens.
  On MySQL a locking read locks the index entries it walks, and an FK check
  share-locks the referenced key's entry — for the composite `(tenant_id,
  id)` keys the very index a `WHERE tenant_id = ?` lock walks. So a lock
  over a tenant's rows that a concurrent FK check may need lists the ids
  first and locks them by primary key (`provision::idps::lock_all`).
- **Named locks** (`db::locks`) replaced Postgres advisory locks: one row per
  name in the `locks` table (`name varchar(128)` primary key), created on
  first use (insert, conflict ignored) and never deleted. `take` holds it
  `FOR UPDATE` until the transaction ends (waits for a holder; creates the
  row in that transaction); `try_take` uses `FOR UPDATE SKIP LOCKED` (skips
  while held) and creates the row autocommitted first, so a holder's
  uncommitted insert never makes a try wait.
  Commit, rollback or a lost connection release it. On SQLite `take` still
  writes and reads its row inside the (already exclusive) write
  transaction, and `try_take` always succeeds without touching the table:
  single instance, and no other write transaction can run meanwhile. Names: `migrations`,
  `bootstrap`, `job:sweeper`, `job:rotation`, `job:secret-expiry`,
  `outbox:{email,telegram,backchannel}` (try), and per tenant
  (`db::locks::per_tenant`) `apply:<id>`, `group-nesting:<id>`,
  `global-admins:<id>`, `idp-domains:<id>`.
- **The migration lock** must exist before any migration: `locks` is not
  created by a migration but by `db::migrate` itself (`CREATE TABLE IF NOT
  EXISTS`, definition `migration::locks`, autocommitted, before the
  migration transaction — like the migrator's own `seaql_migrations`; a
  replica losing a concurrent create finds the table and carries on). Only
  then does the migration transaction take the `migrations` row. A 0.3.0
  database is refused before anything is created. MySQL commits implicitly
  around DDL, which would release the row at the first `CREATE`: there a
  guard transaction (`db::begin_guard`) holds it while the migrations run
  outside any transaction and the startup work after them runs in a
  transaction of its own; the guard commits last. Replicas still migrate
  one at a time, but a failed migration leaves its finished statements
  ([deploy.md](deploy.md#mysql)).
- Subqueries reading the table their UPDATE / DELETE writes are wrapped in a
  derived table (`db::materialized`; MySQL refuses them otherwise). JSON
  columns (string lists, claims, parked identities) are filtered in Rust
  after a narrower query, never with SQL JSON operators.

### Background jobs (`jobs`)

Spawned by `serve::run_with` after migrations: `sweeper`, `rotation`, `secret_expiry`, `outbox` — schedules and behaviour in [jobs.md](jobs.md).

## HTTP surface

Host routing, trust model and the route table: [http.md](http.md).

## Server modules (`crates/server/src/`)

Implemented:

| Module | Responsibility |
|---|---|
| `config` | Env parsing + validation (`env.rs`, `Config::from_lookup` for tests); `PublicUrl` (`public_url.rs`: origin-only `PUBLIC_URL`, `host_kind` → apex / `{slug}` tenant host / custom host candidate / foreign; `custom_host.rs`: `check_custom_host`, the one rule for `tenants.host`, used by tenant creation and `host_kind` alike; `address.rs`: a tenant's host / base URL from its placement, the one derivation behind `Config::tenant_host` / `tenant_origin` / `tenant_base_url` (= `issuer`) / `tenant_base_path` / `tenant_rp_id`, which take the tenant row); `SmtpConfig` (`smtp.rs`: optional `SMTP_URL` + `SMTP_FROM`, both or neither, URL redacted); `TelegramConfig` (`telegram.rs`: bot token / username / webhook secret all or none, API URL https or loopback); redacting `Debug` |
| `error` | `AppError` → JSON `{error, error_description}`; 5xx causes logged, never leaked |
| `app` | `AppState { db, config, migrated, tasks, detached, telegram, upstream, rate_clock }` (`telegram`: the Bot API client; `upstream`: the federation client + discovery / JWKS caches; `rate_clock`: `rate_limit::Clock`, the time source of every rate-limit window (wall clock in production, pinned in integration tests); always pass `rate_clock.now()`, never `Utc::now()`, to `rate_limit::hit`; `tasks`: `TaskTracker` of work handlers leave running after answering, awaited at shutdown; `detached`: `Semaphore` capping it at 64 in flight) and router assembly (trace + metrics layers) |
| `db` | Pool connect; `migrate()` in one transaction holding the `migrations` named lock (`locks` table created first), then the CORS origin backfill; `migrate_and_reconcile()` (startup) adds the system slug reconcile, the refusal of enabled tenants with an invalid slug or custom host, `directory::adopt_apex_tenant` and `builtin_apps::reconcile_all` to it; `lock` (row-lock strengths per backend), `locks` (named locks), `materialized` |
| `health` | `/healthz`, `/readyz` |
| `metrics` | Global Prometheus recorder, `/metrics` router, `http_requests_total` + `http_request_duration_seconds`, `oauth_build_info`. Labels are bounded: `path` = route template (fallback → `unmatched`), `method` = standard verb or `other` |
| `build_info` | `VERSION` (workspace version), `COMMIT` (12 hex digits or `unknown`, baked in by `build.rs` from `GIT_SHA`, else `git rev-parse`), `LONG_VERSION` for `oauth --version`; see [deploy.md](deploy.md#build-version-and-commit) |
| `spa` | `ServeDir` + history fallback for `/` and the SPA areas; writes the `oauth-build` (`<version>+<commit>`), `oauth-tenant` and `oauth-tenant-base` (base URL) `<meta>`s, attribute-escaped, into `index.html` and points its relative `./assets/` URLs at the tenant's base path |
| `serve` | `run` (process-global setup: recorder, binds, signals) → `run_with` (serve, then migrate, then ready; tested in `tests/it/serve.rs`), tracing init, graceful shutdown |
| `keys` | Per-tenant RS256 (2048-bit) / ES256 key generation, `wrap` (AES-256-GCM seal/open, AAD = tenant id ‖ kid), public JWK with RFC 7638 thumbprint as `kid`, `active_signing_key`, `jwks` (next + active + retired-until-`expires_at`). Rotation job lands in step 3. See [Cryptography](#cryptography) |
| `directory` | `nesting` (nested groups: `user_groups` = THE transitive group resolution, one recursive CTE; `insert_edge` = cycle + depth ≤ 8 check and insert under `lock`, the per-tenant `group-nesting:` named lock taken before any row lock; the walks are sea-query recursive CTEs (`WITH RECURSIVE`, Postgres / SQLite / MySQL 8); `edges_below` / `shortest_paths` for transitive members), `create_tenant` (DNS-label slug rules in `slug`, keys + built-in apps in one transaction; `builtin_apps::reconcile_all`), `adopt_apex_tenant` (`apex_tenant.rs`, startup: `APEX_TENANT` set and no `apex` tenant stored → that existing, enabled, regular subdomain tenant becomes it (one UPDATE that re-checks `disabled`, audited as `tenant.update` with `via: "startup"`); naming another than the stored one → refuse; otherwise only a warning that the variable is ignored), `system_tenant` (`reconcile_system_slug`, at startup and bootstrap: refuses a stored system-tenant slug other than `SYSTEM_TENANT_SLUG`, or renames it with `SYSTEM_TENANT_RENAME=1` and retires the old slug), `retired_slugs` (`ensure_slug_not_retired`, `servable_tenant`), `address` (`TenantAddress`, `host_still_valid`: a stored custom host re-checked against today's `PUBLIC_URL` by startup, tenant re-enable and tenancy), `create_user`, `find_user_by_email`, `set_password` (argon2id in `password`), `assign_directory_role`; typed `DirectoryError` |
| `bootstrap` | `oauth bootstrap` logic + report rendering (`render` text lines, `json` for `--output json`); `provisioning` (client-credentials app + management API role + one-time secret) |
| `provision` | `oauth apply`: `spec` (strict YAML schema + duplicate checks), one step per object kind (`users`, `groups`, `idps`, `apps` (+ `app_secrets`: `client_secret_env` registered / rotated / removed through `api::secret_register`, only `managed` secrets), `consents` = required permissions + admin consents, `access` = directory roles + app role assignments) over the management API's validation / write helpers, `group_nestings` (member groups of declared groups, after every group exists; removals before additions), `refs` (up-front check, before the first write, that the file references no user, group or app it deletes; `principals` = the users and groups `users::lock_referenced` / `groups::lock_referenced` lock `FOR KEY SHARE` before any app lock), `app_locks` (locks every existing app apply writes, deletes or only references in one id-ordered pass, before its first app write; refuses declared apps created after it), `grant_locks` (locks every consent grant apply may write in one `ORDER BY id FOR UPDATE` statement, before its first app or consent write; refuses grants created after it), `ctx` (change log = dry-run diff, audit as actor `apply`, `kept` ids for pruning, locked app / grant ids) — see [provisioning.md](provisioning.md) |
| `headers` | `content_type_is`; app-wide security headers on every response: `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and the strict `CONTENT_SECURITY_POLICY` ([http.md](http.md#security-headers)) |
| `tenancy` | `realm::strip` (wraps the whole router in `app.rs`: `/realms/{slug}[/…]` loses the prefix before routing and leaves a `RealmPath`, so realm tenants run the same routes and metric / span templates as host tenants; `realm::outside_realms` keeps the probes off realm paths); `resolve_host` middleware (by stored placement: a `RealmPath` → that slug's `apex_realm` tenant on the apex or `custom_realm` tenant with that `host` on a custom host (else 404), tenant host → its active `subdomain` tenant, custom host → its `custom` tenant (by the UNIQUE `custom_slot`; none → 404, no redirect), apex → the `apex` tenant (looked up by its UNIQUE `apex_slot`) or the apex redirect, else 404; so every apex request but the Telegram webhook reads the database, even without an `apex` tenant: with the database down the apex `GET /` is a 500, not the redirect — no per-process cache, as the adoption can change the answer at a peer's startup) and the `Tenant` extractor reading its result (the row plus its base URL and `base_path` = `/realms/{slug}` or empty, both from `Config`) |
| `secret` | Random bearer secrets (256-bit, base64url), random UUIDv4 handles, SHA-256 storage hash, constant-time compare |
| `cors` | CORS on discovery / JWKS / userinfo / token / revoke only: `validate_origin`, `origin_of` (a redirect URI's origin), `effective_origins` (explicit ∪ a public client's redirect-URI origins; both from `entity::origins`), `tenant_allows` (one lookup in the `application_origins` index), `origins::reconcile_all` (startup backfill); `http` (preflight handlers, `tenant_wide` middleware, `for_client` for token / revoke) — see [CORS](#cors) |
| `oidc` | Protocol endpoints; `params` (duplicate-rejecting form/query parsing, `AuthRequest`), `pkce`, `redirect` (matching + building), `scope` (parsing, resource resolution, `resolve_request` shared by authorize and device authorization), `mrrt` (refresh token redeemed for another consented resource), `assignment` (assignment-required checks), `client_auth`, `client_limit` (failure-only client-auth rate limit), `error` (`OAuthError`, RFC 6749 JSON + `WWW-Authenticate`, `no-store`), `device_authorization` / `device_grant` (RFC 8628); sibling `backchannel`: Back-Channel Logout (`record_client` on issuance, `queue` before sessions are deleted, `token`, `deliver::Notifier` outbox `Courier`) — [backchannel_logout.md](backchannel_logout.md) |
| `device_flow` | Device authorization state: `user_code` (alphabet, normalising, hashing), issue (code pair, user code unique per tenant), lookup by user code, the decision (CAS on `pending`, records the approving session), poll bookkeeping (`slow_down`), the approving session's lock + liveness, denying unredeemed approvals on revocation, consumption |
| `mail` | `Mailer` trait (`Email`, `MailError` transient/permanent) + `SmtpMailer` (lettre, rustls on AWS-LC, webpki roots, 15 s command timeout); `templates` (plain-text link messages and security notices); `outbox` (`enqueue` on the caller's transaction, body sealed, backoff schedule); `tokens` (email link tokens: issue voids the user's older ones of that purpose, atomic single-use `consume` scoped to the tenant); `links::send` (token + message + outbox row) |
| `notify` | Security notices (`notify::event`, `email_changed` to the old address) honouring `notification_prefs` (no row = on); email only to a verified address, Telegram to a linked chat |
| `http` | Shared outbound client recipe (rustls on AWS-LC, webpki roots, no redirects, no proxy, timeouts) and capped body reads |
| `federation` | Upstream OIDC / OAuth2 (relying-party side): `discovery` (discovery + JWKS caches), `exchange` (code exchange), `id_token` (signature + claims), `flow` (begin / finish of a round trip), `state` (single-use `federation_states`), `identities` (links, last-method rule), `group_map` (claim value → group mappings, applied per sign-in), `idps`, `policy`, `profile` (bounding upstream claims), `resolve` (public-address-only DNS), `urls`, `kinds` (per-preset claim checks: Google `hd`, Entra `tid` + `{tenantid}` issuer template + allowed tenants, `xms_edov` / `trust_upstream_email` as verified email), `github` (OAuth2 adapter, no OIDC: `/user` + `/user/emails`, verified primary email, numeric id as subject) — [federation.md](federation.md) |
| `telegram` | Bot: `api` (reqwest `sendMessage` / `setWebhook`, token never logged; outbox `Courier`), `update` (pure update parsing), `links` (link codes, links), `otp` (sign-in codes), `webhook`, `set_webhook` (CLI) — [telegram.md](telegram.md) |
| `authn` | Login JSON API + CSRF guard (`AuthnError`, `JsonBody`), `passkey` (passkey sign-in), `invite_passkey` (invitation accepted with a passkey), `cookie` (session, tx-binding and device cookies; realm tenants append `_{slug}` to their names), `device` (known devices + new sign-in notice), `telegram` (sending sign-in codes), `reset` (password-reset request / completion), `email` (verify / invite link redemption), `federation` / `federation_login` / `federation_link` / `federation_pending` (upstream sign-in, linking callbacks, stage `link`), `device_code` (user-code entry → transaction, device approve / deny), `ctx`, `tx` (login transactions + browser binding), `tx_view` (`GET /api/authn/tx/{id}`), `password`, `mfa` (TOTP / recovery / Telegram codes), `complete` (next step, consent, session + code), `complete_refuse` (completion refusals that close the transaction and deny a device request), `consent_eval` (consent state of a pending request), `session` (cookie), `totp` (RFC 6238 via AWS-LC HMAC, sealed secret, replay-protected step), `recovery`, `rate_limit`, `ip` |
| `consent` | Pure evaluation (granted / needs user / needs admin) + grant lookup / merge-upsert |
| `tokens` | Issuance (`issue_delegated`, `issue_app_only`), `inspect` (access-token resolution incl. user-disabled check), `claims` (pure builders), `jwt` (sign with active key, verify against published keys + `typ`), `opaque`, `refresh` (family state machine, rotation, revocation), `code`, `principal` (groups — transitive, through `directory::nesting::user_groups` — and roles) |
| `jobs` | `sweeper` (incl. audit retention), `rotation`, `secret_expiry` (expiring client-secret warnings), `outbox` (delivery per channel `Courier`: email, Telegram, back-channel logout), leader lock helper |
| `api` | Management REST API: `auth` (`Caller` / `SystemAdmin` bearer extractors), `guard` (administrator protection, last-GlobalAdmin lock), `page` (UUIDv7 keyset pagination), `validate` (client ids, redirect / identifier URIs, scope values), `secret_value` (length / entropy check of caller-supplied client secrets), `secret_register` (lookup-or-insert of a client secret: a supplied value the app already holds returns that secret, shared with `oauth apply`'s `client_secret_env`), `app_rules` (app lookup + row lock, built-in protection, credential protection of privileged apps, lifetime and per-app caps), `extract` (JSON-error extractors), one module per resource (`tenants`, `tenant_users` (system admin: another tenant's users, password / MFA reset), `users`, `user_actions`, `user_invite`, `user_identities`, `groups`, `group_nesting` (member groups, parent groups, transitive members with path), `directory_roles`, `applications`, `identity_providers` (+ `idp_body`, `idp_validate`, `idp_rules` (per-kind cross-field rules + defaults), `idp_update` (the update rule set shared with `oauth apply`: secret drop, generation bump, mapping checks, unlink / mapped-membership drop), `idp_group_mappings`), `apps_secrets`, `apps_scopes`, `apps_roles`, `apps_permissions`, `role_assignments`, `consents`, `audit_events`, `me`, `me_mfa`, `me_email`, `me_passkeys`, `me_telegram`, `me_identities`, `user_passkeys`), `reauth` (password-or-passkey re-authentication) |
| `webauthn` | Own WebAuthn verifier on AWS-LC + `ciborium`: `cbor`, `authdata`, `cose`, `client_data`, `register`, `assert` — see [passkeys.md](passkeys.md) |
| `passkey` | Passkey ceremonies over the DB: `challenge` (single-use, 5 min), `store` (credentials, user handle, last-method rule), `wire` (browser JSON, options) |
| `authz` | Pure permission matrix (directory roles, `Directory.Read.All` / `ReadWrite.All`) and administrator protection |
| `audit` | Closed `EventType` set, `record` (on the mutation's transaction), `token_replay`, retention `sweep` |

## Cryptography

All of the application's own cryptography uses AWS-LC (`aws-lc-rs`), except
password hashing. (`ring` is still linked transitively through sqlx's rustls
for the database TLS connection; that is the TLS stack's choice, not ours.)

| Use | Primitive |
|---|---|
| Token signing keys | RSA-2048 (RS256) and P-256 (ES256) generated by AWS-LC, stored as PKCS#8 DER; JWS via `jsonwebtoken` with its `aws_lc_rs` backend (RSA keys reach it as PKCS#8 PEM — AWS-LC can't export the PKCS#1 DER its raw-DER path expects) |
| Secrets at rest (signing keys, TOTP, outbox bodies, IdP client secrets, upstream PKCE verifiers) | AES-256-GCM under `OAUTH_MASTER_KEY`, random 96-bit nonce, sealed as `nonce ‖ ciphertext ‖ tag`, AAD binding the blob to its row (signing keys: tenant id ‖ kid; TOTP: `"totp"` ‖ tenant id ‖ user id; outbox: `"outbox"` ‖ tenant id ‖ message id; IdP: `"idp"` ‖ tenant id ‖ IdP id; PKCE: `"fedpkce"` ‖ tenant id ‖ state id) |
| Upstream ID tokens | RS256 / ES256 / EdDSA verified with AWS-LC via `jsonwebtoken`; the algorithm comes from the JWK, never the token — [federation.md](federation.md#security-model) |
| Bearer values (session and device cookies, codes, refresh / opaque access tokens, client secrets, recovery codes, email link tokens, upstream `state`) | 256 random bits from AWS-LC; stored as SHA-256 only, looked up by hash (secrets compared in constant time) |
| TOTP | HMAC-SHA-1 (AWS-LC), 6 digits, 30 s, ±1 step, last used step stored (no replay) |
| PKCE | S256 only; required for every client except confidential ones that opted out (`pkce_required: false`), which still authenticate with their secret |
| `kid` | RFC 7638 JWK thumbprint (SHA-256) |
| Passkeys | WebAuthn assertions verified with AWS-LC (ES256 P-256, EdDSA Ed25519, RS256 ≥ 2048 bits); challenges stored as SHA-256 — [passkeys.md](passkeys.md) |
| Passwords | argon2id (`argon2` crate), OWASP params m = 19 MiB, t = 2, p = 1; salt and one-time passwords from AWS-LC's RNG |

The `rsa` crate (RUSTSEC-2023-0071, Marvin timing attack) is deliberately
absent from the dependency graph. Building `aws-lc-sys` needs only a C
compiler.

## Crates

- `crates/entity` — SeaORM entities, one module per table, closed value sets
  in `enums.rs`.
- `crates/migration` — `Migrator`: one portable baseline (`m20261205_000001_baseline`,
  sea-query builders only, no raw SQL), append-only from 0.4.0 on.

## Data model

Every table but `tenants` carries `tenant_id`; child rows reference parents
through `(tenant_id, id)` composite FKs, so the database rejects links across
tenants. PKs are app-generated UUIDv7, timestamps `timestamptz`, enumerations
a bounded string + `CHECK (col IN (…))` (no native enum types). The schema is
dialect-neutral (rules in `crates/migration/src/lib.rs`): string lists (`[]`
below) are JSON arrays (`entity::StringList`); CHECKs are comparisons, `IN`
lists, NULL combinations and character lengths, while formats, list sizes
and byte lengths are validated by the application; case-insensitive uniqueness is a stored key
column (`entity::fold::key`) under a plain UNIQUE; "at most one row with X" is
a nullable slot column under a UNIQUE (NULLs never collide) tied to its
source by a CHECK. Deleting a tenant cascades to everything it owns.

| Table | Notes |
|---|---|
| `tenants` | `slug` unique (`^[a-z0-9][a-z0-9-]{1,62}$`, reserved list in `directory::slug`), `is_system` (at most one: `system_slot` TRUE only there, UNIQUE), `disabled`, `audit_retention_days`, `mfa_policy` optional\|required, `logout_revokes_refresh_tokens` (default true), `allow_non_expiring_secrets` (default false), `placement` subdomain\|apex\|apex_realm\|custom\|custom_realm (default subdomain, fixed at creation: the tenants API and bootstrap create `subdomain`, `apex_realm`, `custom` or `custom_realm` (`directory::CREATABLE_PLACEMENTS`, validated with the host by `directory::TenantAddress::new`), `apex` only comes from the `APEX_TENANT` adoption; the system tenant always subdomain), `host` (custom DNS name, set iff `custom*`, `PublicUrl::check_custom_host`: lower-case, outside the apex; fixed), `apex_slot` (TRUE only on the `apex` tenant, UNIQUE: at most one) and `custom_slot` (= `host` of a `custom` tenant, UNIQUE `tenants_custom_slot_key`: one root tenant per host, `db::errors::TENANTS_CUSTOM_SLOT` → 409); the slot ↔ placement ↔ host ties are the application's (`TenantPlacement::apex_slot` / `custom_slot`, set wherever `placement` is written; `tests/it/app_invariants.rs` checks every creation path and the `APEX_TENANT` adoption): no CHECK over two columns can be added to an existing table portably. The tenants API's PATCH (which refuses disabling the `apex` tenant) holds the tenant row `FOR NO KEY UPDATE` and the adoption's UPDATE matches only `disabled = false`, so a concurrent disable can't leave a disabled `apex` tenant behind |
| `retired_tenant_slugs` | PK `slug`, `tenant_id` (the system tenant), `retired_at`: slugs the system tenant was renamed away from, reserved against regular tenants for good (`directory::retired_slugs`, its only writer: append-only, called only by `reconcile_system_slug`; system-tenant-only by a composite FK to the system tenant's `(id, system_slot)`, which also keeps it from being deleted) |
| `users` | `user_type` member\|guest, `email` unique per tenant case-insensitively (casing kept; UNIQUE `(tenant_id, email_key)`, `email_key` = `fold::key(email)` set by the entity's `before_save`), `password_hash` (argon2id PHC, nullable), `must_change_password`, `disabled`, `first_device_at` (first sign-in device recorded), `webauthn_handle` (random 32-byte WebAuthn user handle) |
| `webauthn_credentials` · `webauthn_challenges` | passkeys (credential id unique per tenant, COSE key, counter, backup flags) and single-use 5-min ceremony challenges — [passkeys.md](passkeys.md) |
| `user_totp` · `user_recovery_codes` | sealed TOTP secret + `confirmed_at`; SHA-256 code hashes + `used_at` |
| `groups` · `group_members` · `group_nestings` | static groups; members are users (`group_members`) and groups (`group_nestings`: `member_group_id` is a member of `group_id`, composite FKs cascading both ways, CHECK not self, `managed`); acyclic and at most 8 edges deep (`directory::nesting`), membership is transitive everywhere (claims, roles, assignment); `display_name` unique per tenant case-insensitively (UNIQUE `(tenant_id, display_name_key)`, filled by the entity's `before_save`); a membership is `manual` (an admin added it) and/or kept by an IdP's group mappings (`idp_id`) — [federation.md](federation.md#group-mappings) |
| `directory_role_assignments` | (user, role) unique; role GlobalAdmin\|ApplicationAdmin\|UserAdmin |
| `applications` | `client_id` unique per tenant, `client_type` confidential\|public, `builtin`, `redirect_uris[]`, `post_logout_redirect_uris[]`, `web_origins[]` (explicit CORS origins, ≤ 32; with the redirect-URI origins indexed in `application_origins`, kept by the entity's `after_save`), `identifier_uri` (unique per tenant), `access_token_format` jwt\|opaque, `signing_alg` RS256\|ES256, `groups_claim_format` id\|name, `id_token_groups` none\|all\|assigned, `id_token_roles` none\|assigned, `assignment_required`, access TTL 300–86400 s, refresh TTL, `device_code_enabled` (RFC 8628 opt-in), `pkce_required` (`false` only for confidential clients, DB CHECK), `allow_localhost_redirect` (`true` only for public clients, DB CHECK), `mfa_policy` inherit\|required, `backchannel_logout_uri` (https; [backchannel_logout.md](backchannel_logout.md)), `backchannel_logout_session_required` |
| `client_secrets` | SHA-256 hash, display `hint`, optional `expires_at` (`NULL` only where the tenant's `allow_non_expiring_secrets` allowed it at creation), `expiry_notified_at` (expiry warning queued); generated or caller-supplied value; many per app for rotation; `managed` = registered or adopted by `oauth apply` (`client_secret_env`) |
| `app_scopes` · `app_roles` | delegated scopes (`admin_consent_required`) and app roles (`allowed_member_types` ⊆ {user, application}); `value` unique per app |
| `app_required_permissions` | client app → resource app, exactly one of `scope_id` / `app_role_id` (FK’d through the resource app) |
| `app_role_assignments` | role of a resource app → exactly one principal column (`user_id` / `group_id` / `client_application_id`) so deleting the principal cascades |
| `consent_grants` | (client, resource, user) unique; `user_id` NULL = tenant-wide admin consent (`admin_grant` TRUE only there: one per client + resource); `scopes[]` |
| `signing_keys` | `kid` (JWK thumbprint) unique, `alg`, `status` next\|active\|retired (≤ 1 active and ≤ 1 next per tenant+alg: UNIQUE `(tenant_id, alg, slot)`, `slot` = status unless retired), sealed private key (PKCS#8 DER, both algs), `public_jwk`, `activated_at` / `retired_at` / `expires_at` |
| `sessions` | `token_hash` (cookie), `amr[]`, `auth_time`, ip, user agent, `expires_at` (`SESSION_TTL_HOURS`); `id` is the `sid` claim. `session_clients` `(session_id, application_id)`: clients that obtained tokens in it (Back-Channel Logout recipients; cascades with the session and the app) |
| `login_transactions` | random UUIDv4 `id` (the `tx` handle), `binding_hash` (SHA-256 of the browser's tx-binding cookie), client app, `params` jsonb (validated `AuthRequest`), `stage` password\|link\|mfa\|mfa_enroll\|change_password\|consent, user / amr / auth_time once known (a step-up starts with the session's), `session_id` when an existing session only needs consent or is stepped up (`step_up`: completion requires it still live and upgrades it in place: same id, new amr / auth_time, rotated cookie) (a device sign-in names its `device_authorizations` row in `params.device`), `pending_identity` jsonb (stage `link`), `federated` jsonb (IdP + generation of an upstream sign-in); 15 min |
| `identity_providers` · `user_identities` · `federation_states` · `idp_group_mappings` | upstream providers, `kind` oidc\|google\|entra\|github (name unique per tenant, sealed secret, policy, MFA trust, email domains, `hosted_domain`, `allowed_tenants[]`, `trust_upstream_email`), linked (IdP, subject) per user (one per IdP), single-use 10-min round-trip state, upstream claim value → local group — [federation.md](federation.md#data) |
| `device_authorizations` | `device_code_hash` (unique), `user_code_hash` (unique per tenant), client, scopes (OIDC + bare resource values), resource app, `status` pending\|approved\|denied, `user_id` (who decided) + `amr` / `auth_time` of the approving sign-in, `approved_session_id` (plain column: redemption locks that session and refuses once it ended), `interval_secs` (5, +5 per `slow_down`, ≤ 60), `last_polled_at`, `decided_at`, `consumed_at` (single redemption); 15 min |
| `authorization_codes` | `code_hash`, client, user, session, redirect URI, scopes (OIDC + bare resource values), resource app, nonce, S256 challenge, amr, auth_time; 60 s, `consumed_at` (single use) |
| `refresh_tokens` | `token_hash`, `family_id`, client, user, session, originating code, scopes, resource, amr, auth_time, `expires_at` (fixed per family), `rotated_at`, `revoked_at` |
| `opaque_access_tokens` | `token_hash`, client, resource, user, originating code / family, `claims` jsonb, `expires_at`, `revoked_at` |
| `rate_limit_buckets` | (tenant, SHA-256 of key, window start) → count, `expires_at` |
| `outbox` | `channel` email\|telegram\|backchannel, `recipient`, `kind` (a fixed lowercase identifier), `subject`, `body_enc` (sealed: bodies carry link tokens; NULL once sent or dead), `attempts`, `next_attempt_at`, `last_error` (error kind only), `sent_at`, `dead_at`, `expires_at` (= the link's lifetime, notices 24 h). Only the tenant FK |
| `email_tokens` | `token_hash` (unique), user, `email` (the address at issue time; redeeming requires it unchanged), `purpose` verify\|reset\|invite\|change (24 h / 30 min / 7 d / 24 h), `new_email` (change only, CHECK), `consumed_at` (single use) |
| `known_devices` | (tenant, user, SHA-256 of user id ‖ device cookie) unique, user agent, `first_seen` / `last_seen`, `expires_at` 1 y (refreshed per sign-in) |
| `telegram_links` · `telegram_link_codes` · `telegram_otps` | linked chat per user, single-use 10-min link codes, per-transaction 5-min sign-in codes — [telegram.md](telegram.md#data) |
| `notification_prefs` | PK (tenant, user, event ∈ password_changed, mfa_changed, email_changed, new_sign_in, token_reuse, identity_linked); `email`, `telegram` booleans; no row = both on |
| `audit_events` | `at`, `actor_type` user\|application\|system + `actor_id`, `event_type` (closed Rust enum `audit::EventType`; the DB doesn't check it, so retired types stay valid history), `target_type` + `target_id`, `outcome` success\|failure, `ip`, `details` jsonb (never secrets). No FKs besides the tenant: events outlive what they mention. Indexed `(tenant_id, id DESC)` for newest-first listing, `(tenant_id, at)` for retention |

`user_totp.last_used_step` prevents TOTP replay.
`api::validate::identifier_uri` lets an app use an `identifier_uri` of the
form `api://X` only when X is its own (immutable) `client_id`, so `api://X`
always names one app (identifier URI first, then client id).
`session_id` / `authorization_code_id` / `family_id` are plain columns, not
FKs: sessions and codes are swept while the tokens they produced live on.

## Protocol

### Authorization request (`/oauth2/authorize`)

- `response_type=code` only, `response_mode=query` only; PKCE
  `code_challenge_method=S256` mandatory for every client, except that a
  confidential client with `pkce_required: false` may send no
  `code_challenge` at all (one that is sent is checked in full; a lone
  `code_challenge_method` is `invalid_request`); `request` /
  `request_uri` → `request_not_supported`.
- `redirect_uri` is required and must equal a registered URI exactly, except
  RFC 8252 loopback: a URI registered as `http://127.0.0.1/…` or
  `http://[::1]/…` (no port) matches any port — and `http://localhost/…`
  likewise for a public client with `allow_localhost_redirect`
  (`oidc::redirect::loopback_hosts`, the one source of the rule for
  registration, matching and CORS). Until `client_id` and
  `redirect_uri` are validated, errors are 400 JSON, never redirects; after
  that, errors redirect with `error`, `error_description`, `state` and `iss`
  (RFC 9207, also on success).
- Scopes: `openid profile email offline_access groups roles` plus scopes of at most one
  resource app per request (one refresh token still spans resources, see
  the token endpoint), `{identifier_uri}/{value}` or `api://{client_id}/{value}`;
  `{resource}/.default` = the client's registered required delegated
  permissions on it. At least one scope is required. `groups` and `roles`
  are known so clients that always request them (Headlamp, Grafana, ArgoCD)
  aren't refused, but release nothing by themselves: the client's
  `id_token_groups` / `id_token_roles` alone decide whether ID tokens /
  userinfo carry groups / roles. Like every OIDC scope they are kept in the
  grant and can be narrowed away, never added, on refresh; resource apps may
  not expose them. Unknown scopes stay `invalid_scope`.
- `prompt=none|login|consent` (`none` alone), `max_age`. With a valid session
  (and no `prompt=login` / `max_age` violation) and consent satisfied, the
  code is issued immediately; otherwise a login transaction is created.
  `prompt=none` → `login_required` / `consent_required` instead.

### Consent and assignment required

A delegated scope needs a user or tenant-wide admin grant for (client,
resource); `admin_consent_required` scopes are never offered to users. An app
with `assignment_required` serves only principals holding one of its roles,
checked before consent and on every token grant: [consent.md](consent.md).

### Token endpoint

- Client auth: `client_secret_basic` or `client_secret_post` for confidential
  clients (unexpired secrets, SHA-256 compared in constant time), `client_id`
  alone for public clients (a public client sending a secret is rejected);
  more than one method → `invalid_request`. The same `client_auth` serves
  revoke, introspect and device authorization.
- Failed client authentication is rate limited (`oidc::client_limit`,
  bucket `authn::rate_limit::CLIENT_AUTH_FAILURES`): 10 failures / 5 min
  per tenant + claimed `client_id` + client IP (IPv6 per /64, derived like
  every other rate limit), shared by token (every grant), revoke,
  introspect and devicecode. Only failures count (a malformed Basic header
  or a request without `client_id` names no bucket and isn't counted). A
  full bucket is checked before the client is looked up and answered `429`
  + `Retry-After`, `{"error":"invalid_client"}` — `invalid_client` is
  RFC 6749's code for failed client authentication (`slow_down` is RFC 8628
  device polls only), 429 marks it temporary — WITHOUT verifying the
  secret, so further guesses learn nothing, a correct secret from that
  address is refused too until the window ends, and unknown client_ids
  behave exactly like known ones. Keyed by IP so a guesser locks a client
  out only from the guesser's own address. Concurrent attempts may all pass
  the check before any is counted (overshoot ≤ the burst in flight):
  counting before verification would make every success write twice and
  refuse a busy client's parallel calls. The failure that fills an
  existing client's bucket is audited once (`client_auth.lockout`; not for
  an unknown client_id, whose events would name nothing and let random ids
  flood the audit log — the response is the same); refused attempts count in
  `oauth_client_auth_rate_limited_total{endpoint}`.
- `authorization_code`: code must belong to the client, be unexpired and
  unconsumed, `redirect_uri` must match, PKCE verified — all **before** the
  atomic consume, so nobody without the verifier can burn a code. A code
  issued without a `code_challenge` refuses any `code_verifier`
  (`invalid_grant`, downgrade protection, RFC 9700 §2.1.1) and is redeemable
  only while its client still has `pkce_required: false`. Consume
  and token issuance share one DB transaction: a concurrent redemption waits
  on the code's row lock, then finds it consumed. The code's session must
  still exist: the transaction locks its user, its client and resource apps
  (`backchannel::lock_apps`), then the session (`backchannel::record_client`,
  `FOR KEY SHARE`, before the consume — lock order user → application → session → tokens) and refuses with `invalid_grant` once
  it has ended, so a logout either kills the unredeemed code or waits for the
  redemption and then revokes and announces its tokens. A consumed code presented
  again revokes the refresh-token families and opaque access tokens it
  produced (RFC 6749 §4.1.2). `backchannel::lock_user` re-reads the user
  under its lock: one disabled or deleted while the redemption waited on it
  gets `invalid_grant` (a `disabled` read before the lock is stale). Replay detection works while the code row
  exists, i.e. until the sweeper deletes it (≤ 60 s after its 60 s expiry);
  later replays just get `invalid_grant`.
- `refresh_token`: only for grants that included `offline_access`; every
  use rotates within one family (reuse revokes it), and a refresh may mint
  an access token for another resource (multi-resource refresh): rotation,
  races and MRRT in [refresh_tokens.md](refresh_tokens.md). The grant
  locks the user first and re-reads them under that lock: one disabled or
  deleted meanwhile gets `invalid_grant`.
- `client_credentials`: confidential clients only; `scope` must be exactly
  `{resource}/.default`; `roles` = app roles of the resource assigned to the
  client app (only roles allowing `application` members; delegated tokens
  only get roles allowing `user`); no refresh / ID token. App-only tokens
  carry no `scp`, so resources must authorize them by `roles`.
- `urn:ietf:params:oauth:grant-type:device_code` (RFC 8628): [device_code.md](device_code.md).
- Responses `Cache-Control: no-store`; errors RFC 6749 §5.2 JSON (401 +
  `WWW-Authenticate: Basic` for `invalid_client` after Basic auth).

### Tokens

| Token | Format / signing | Claims |
|---|---|---|
| Access (delegated) | The **resource** app's `access_token_format` (JWT RFC 9068, header `typ: at+jwt`, or opaque) and `signing_alg`, TTL `access_token_ttl_secs` | `iss sub aud exp iat nbf jti client_id azp tid oid sid amr acr auth_time scp roles groups ver idtyp=user` (`acr: "mfa"` only after a multi-factor sign-in); `aud` = resource `identifier_uri` or `api://{client_id}`; `scp` = resource scope values; `roles` = user's and user's groups' (transitive: nested groups count) app roles of the resource; `groups` = every group the user is in directly or through nested groups, as ids, or display names when the resource's `groups_claim_format` is `name` (read at issuance, so a rename shows on the next token); more than 200 → omitted and `hasgroups: true` (either format) |
| Access (OIDC scopes only) | JWT RS256, 1 h | as above (`groups` always ids) with `aud = {issuer}/oauth2/userinfo`, `scp` = the OIDC scopes — the only tokens userinfo accepts |
| Access (app-only) | resource settings | `sub = oid =` client app id, `idtyp=app`, `roles`, no `scp` |
| ID token | JWT signed with the **client** app's `signing_alg`, `typ: JWT`, 1 h | `aud = client_id`, `azp`, `nonce`, `auth_time`, `amr`, `acr` (`mfa`, multi-factor sign-ins only), `sid`, `oid`, `tid`, `at_hash`, `ver`, plus `name preferred_username` (profile) and `email email_verified` (email), and `groups` / `hasgroups` per the client's `id_token_groups` (`all` = every group, `assigned` = groups holding one of the client's user roles) in the client's `groups_claim_format`, overage rule as for access tokens; `roles` per the client's `id_token_roles` (`assigned` = values of the client's own user roles held directly or via a group, as in access tokens for it; no overage marker: `MAX_ROLES` ≤ `MAX_GROUPS`, asserted at compile time) |
| Refresh | opaque, rotating | — |

`amr` values per sign-in method: [authn.md](authn.md#login-transactions).
Opaque access tokens store the same claim set as `claims` jsonb. JWT
verification (userinfo, introspection, `id_token_hint`) accepts only keys the
tenant still publishes and checks `typ`, so ID tokens can't pose as access
tokens.
Discovery's `claims_supported` lists ID token / userinfo claims only (incl.
`groups` / `hasgroups` and `roles`, which `id_token_groups` /
`id_token_roles` can add), so the access-token-only `scp` isn't in it. Consumers binding to group
names either validate access tokens for a resource app with
`groups_claim_format: name`, or (Kubernetes structured authentication fed the
ID token by Headlamp, Grafana) read the ID token of a client app with
`id_token_groups: all|assigned` and `groups_claim_format: name`.

### Userinfo, introspection, revocation, logout

- **userinfo** (`Authorization: Bearer` only): token must be valid, `aud` =
  the userinfo audience and `scp` ∋ `openid`; returns `sub` + profile/email
  claims per granted scope, plus `groups` / `hasgroups` per the token's
  client's `id_token_groups` and `roles` per its `id_token_roles` (options,
  memberships and assignments read at call time).
  Resource tokens are refused (Entra behaviour:
  userinfo needs a token for the userinfo audience).
- **introspect**: confidential clients only. Refresh tokens are reported
  active only to their client (scope qualified as in token responses);
  access tokens only to their client (`client_id`) or their resource (the
  caller's app id = the token's resource app id). Tokens of a disabled user
  are inactive. Anyone else gets `{"active": false}` — the same as an
  invalid token.
- **revoke**: any authenticated client for its own tokens. Refresh token →
  whole family; opaque access token → revoked; JWTs can't be recalled. Always
  200 for unknown / foreign tokens.
- **logout** (`GET`): with a valid `id_token_hint` (signature + issuer
  verified, expiry ignored) whose `sub` is the session's user, the session
  ends (row deleted, cookie cleared) and the browser goes to
  `post_logout_redirect_uri` (+ `state`) if the hint's client registered it
  (unregistered → 400, nothing ended), else to the SPA page
  `/logout?signed_out=1` (a navigation never ends on raw JSON).
  Without a valid hint, or with another user's, nothing ends: 302 to the SPA
  confirmation page `/logout`, which signs out via `POST /oauth2/logout`
  (JSON + `Origin`, see [api/authn.md](api/authn.md)) —
  a cross-site `<img>` can't log anyone out. Back-Channel Logout and refresh
  revocation on logout: [backchannel_logout.md](backchannel_logout.md).

### CORS

Only discovery, JWKS, token, revoke and userinfo answer cross-origin; an
app's allowed origins are its `web_origins` plus (public clients) its
redirect URIs' origins, indexed in `application_origins` for the tenant-wide
lookup: [cors.md](cors.md).

### Sessions & CSRF

Cookies, browser binding, CSRF and client IPs: [authn.md](authn.md#sessions--csrf).

### Metrics

`oauth_logins_total{outcome}` (success, invalid_credentials, mfa_failed,
disabled, rate_limited, upstream_failed), `oauth_tokens_issued_total{grant,format}`,
`oauth_token_errors_total{error}`,
`oauth_client_auth_rate_limited_total{endpoint}` (token, revoke, introspect,
devicecode), `oauth_build_info{version,commit}` (gauge, always 1, set by
`metrics::install`) — label values are compile-time constants.

### Built-ins per tenant

`create_tenant` (and bootstrap for the system tenant) provisions, atomically with the
tenant row: one active RS256 and one active ES256 key; `management-api`
(confidential resource, `identifier_uri = api://management-api`, delegated
scope `Directory.AccessAsUser` [admin consent], app roles `Directory.Read.All`
and `Directory.ReadWrite.All` for applications); `admin-portal` and
`my-account` (public SPA clients, redirect `{origin}/admin/callback` /
`{origin}/myaccount/callback`, post-logout to the area root, 24 h refresh TTL),
each requiring the management-api scope and pre-consented by a tenant-wide
admin `consent_grant`. The SPA URIs derive from `PUBLIC_URL`, so
`builtin_apps::reconcile_all` rewrites them for every tenant at each startup
(idempotent, inside the migration transaction, before `/readyz` turns ready).

## Management API

`/api/v1` — contract and permission matrix in
[api/management.md](api/management.md). Bearer tokens only (no cookies,
no CSRF surface): an access token of the host's tenant (JWT verified
against its published keys, or an active opaque token), `tid` = that
tenant, audience = the tenant's built-in `management-api`. Delegated tokens
need `scp ∋ Directory.AccessAsUser` and a still-existing session (`sid`),
and act through the user's directory roles (any role reads the directory;
GlobalAdmin writes everything, UserAdmin users / groups, ApplicationAdmin
apps / grants); app-only tokens act through their CURRENT
`Directory.Read.All` / `Directory.ReadWrite.All` assignments (looked up
per call, not taken from the token) and never touch directory roles or
tenants; a tenant's GlobalAdmin edits its own `settings`. `/api/v1/tenants` exists only on
the system host and is for GlobalAdmins of the system tenant (`is_system`; slug `SYSTEM_TENANT_SLUG`), who can also look up another tenant's users and reset their password / MFA there (`tenants/{slug}/users`, audited in both tenants' logs). Administrators can only be modified by GlobalAdmins;
the last enabled GlobalAdmin can't be removed (per-tenant `global-admins:` lock
serializes the check, and role checks lock the target user row); built-in
apps are GlobalAdmin-only and read-mostly; management-API grants, and the
credentials / redirect URIs of apps holding them, need a GlobalAdmin.
Refresh-token lifetimes are capped (90 days; public clients 7 days). Objects of other tenants are 404, never 403.

Every mutation writes its `audit_events` row in the same transaction; the
login API records sign-ins (success with the new session, failures with a
reason code; rate-limited attempts are not logged) and forced password
changes; the token endpoint records refresh-token reuse and code replay.
Withdrawing a consent grant or deleting a scope revokes the tokens built on
it: [refresh_tokens.md](refresh_tokens.md#revocation-by-directory-changes).

## Sign-in methods

Login flow, stages, `amr`, rate limits and the last-method rule in [authn.md](authn.md).
Email (optional) [email.md](email.md), passkeys [passkeys.md](passkeys.md), Telegram
(optional) [telegram.md](telegram.md), upstream identity providers [federation.md](federation.md).

## Frontend (`web/`)

See [frontend.md](frontend.md): one Vue 3 SPA (`/` portal, `/login`, `/logout`, `/myaccount`,
`/admin`) served same-origin on every tenant host.

## Deployment

Multi-stage `Dockerfile` (node 22 → rust 1.99.0 → debian bookworm-slim, uid
10001). The repository carries no deployment manifests (both environments
are Argo CD Applications of chart `oauth` in the deploy repo; their Secrets
live in the ansible repo); the requirements any deployment must meet (apex + wildcard
host and TLS, `Host` passed unchanged, probes, metrics port, Secret vs config
env, one database (Postgres, MySQL 8, or SQLite for a single instance), migrations
on startup, replicas) are in
[deploy.md](deploy.md#deployment-requirements), and
[examples/k8s.yml](examples/k8s.yml) is a non-authoritative Kubernetes example.
CI builds the image on
every PR (no push) and publishes it to GHCR from `main` and `v*` tags; Argo CD
Image Updater rolls test.oauth.cz to every `main` build and oauth.cz to every
release — see [deploy.md](deploy.md).
