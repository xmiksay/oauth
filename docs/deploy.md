# Deployment and releases

Images are built by `.github/workflows/ci.yml` and published to
`ghcr.io/xmiksay/oauth`. This repository carries no deployment manifests and
CI never touches a cluster: both environments are Argo CD Applications in the
separate deploy repo `Sourcelab/deploy` (chart `oauth`), whose Image Updater
picks new image tags from GHCR; their Secrets, databases and certificates
belong to the ansible repo `Sourcelab/ansible` (role `oauth`). [`examples/k8s.yml`](examples/k8s.yml) is a non-authoritative example
(ConfigMap, Deployment, Service, PodDisruptionBudget, Ingress) used by nothing
and not tested; the requirements below are what any deployment must meet.

## Deployment requirements

The image runs `oauth serve` as uid 10001 (read-only root filesystem is fine;
it writes nothing to disk — except the database file with SQLite, which
needs a writable volume). One-off commands use the same image:
`oauth bootstrap --admin-email …` (first Global Admin, prints a one-time
password; `--tenant` / `--provisioning-app` for a regular tenant and a
client-credentials app; `--output json` for automation: one JSON object
on stdout, [provisioning.md](provisioning.md#--output-json)), `oauth apply -f tenant.yaml` (declarative tenant
state, [provisioning.md](provisioning.md)) and `oauth telegram set-webhook`
(with Telegram).

**Hosts and TLS.** Tenant `t` lives at `t.<PUBLIC_URL host>` and the apex
serves the system redirect (or the [apex tenant](#apex-tenant)), the
[realm tenants](#realm-tenants) under `/realms/{slug}` and the
Telegram webhook, so DNS and the ingress
need both the apex and a one-label wildcard (`id.example.com`,
`*.id.example.com`) routed to the app, and TLS needs a certificate covering
both (a wildcard certificate can only be issued through ACME DNS-01). Nested
hosts (`a.b.id.example.com`) are never tenants. `PUBLIC_URL` is the external
https origin (no path); `COOKIE_SECURE=false` only with an `http://`
`PUBLIC_URL` (local development).

**Ingress / reverse proxy.** It must pass the client's `Host` (or HTTP/2
`:authority`) through unchanged: the tenant is resolved from it. The server
never reads `X-Forwarded-Host` / `Forwarded`, so a proxy that rewrites `Host`
and relies on those headers to carry the original breaks tenancy (every
request 404s). No shared cache or CDN in front may key responses on the path
without the host. Set `TRUSTED_PROXY_HEADER` (e.g. `X-Forwarded-For`, its
right-most entry is used: exactly one proxy hop) only when such a proxy sets
it; otherwise leave it unset and the TCP peer address is the client IP
(ingress-nginx: keep `use-forwarded-headers` off unless another trusted proxy
sits in front of it). The trust model is in
[http.md](http.md).

**Ports and probes.** `LISTEN_ADDR` (default `0.0.0.0:8080`) serves the app;
`METRICS_ADDR` (default `0.0.0.0:9090`) serves only `GET /metrics`
(Prometheus; includes `oauth_build_info{version,commit}`, see
[Build version and commit](#build-version-and-commit)) and must not be
exposed publicly. Probes on the app port, any
host: liveness `GET /healthz` (process alive, no DB dependency) and readiness
`GET /readyz` (503 until migrations are done, and whenever the DB is
unreachable). No startup probe is needed: the listener opens before
migrations run, so a replica waiting on the migration lock passes liveness
and stays out of the Service. On SIGTERM both listeners drain gracefully;
give the pod a short pre-stop delay (endpoints drop it before it stops
accepting connections) and a termination grace period of at least 75 s
(5 s pre-stop + an outbox send in flight, at most 60 s —
[email.md](email.md#delivery)). The server never calls the Kubernetes API (no
service-account token needed).

**Configuration.** All configuration is environment variables, parsed at
startup (an invalid value fails startup); `.env.example` is the authoritative,
commented list.

| Secret (credentials, keys) | Plain config |
|---|---|
| `DATABASE_URL` (required) | `PUBLIC_URL` (required) |
| `OAUTH_MASTER_KEY` (required; 32 bytes base64) | `LISTEN_ADDR`, `METRICS_ADDR`, `LOG_FORMAT` (`json` in clusters), `RUST_LOG` |
| `SMTP_URL` (with `SMTP_FROM`) | `KEY_ROTATION_DAYS`, `KEY_PREPUBLISH_HOURS`, `SESSION_TTL_HOURS` |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET` (with `TELEGRAM_BOT_USERNAME`) | `COOKIE_SECURE`, `TRUSTED_PROXY_HEADER`, `WEB_DIST_DIR` |
| | `SMTP_FROM`, `TELEGRAM_BOT_USERNAME`, `TELEGRAM_API_URL` |
| | `SYSTEM_TENANT_SLUG` (default `system`), `SYSTEM_TENANT_RENAME` (`1` / `0`, default `0`) |
| | `APEX_TENANT` (unset; adopted once, then ignored — [apex tenant](#apex-tenant)) |

Email is on only with both `SMTP_URL` and `SMTP_FROM`, Telegram only with all
three `TELEGRAM_*` above; a partial set fails startup. Back up
`OAUTH_MASTER_KEY`: it seals the signing keys, TOTP secrets, upstream IdP
client secrets and queued messages, and losing it makes them unreadable.

<a id="system-tenant-slug"></a>**System tenant slug.** The tenant that manages
the others lives at `<SYSTEM_TENANT_SLUG>.<PUBLIC_URL host>` (default
`system`); the apex redirects to its `/admin`. Pick it before the first
`oauth bootstrap`, which creates the tenant under that slug. It must be a
valid tenant slug that is not on the reserved list (`www`, `api`, `admin`, …);
`system` itself stays reserved for regular tenants even after the system
tenant moved away from it, so nobody can take over its old host. Changing it
later: a replica (or `oauth bootstrap`) whose `SYSTEM_TENANT_SLUG` differs
from the stored system tenant's slug refuses to start, naming both. Set
`SYSTEM_TENANT_RENAME=1` to rename instead: startup renames the system tenant
in the migration transaction (refused if another tenant already has the slug),
retires the old slug (above), audits it as `tenant.rename` (actor `system`, details `from`, `to`, `via`:
`startup` or `bootstrap`) and points
its built-in SPAs' redirect URIs at the new host. **Renaming changes the
system tenant's host and therefore its issuer**: the old host answers 404,
tokens it issued name the old issuer and stop validating, its browser
sessions (host-only cookies) stay behind on the old host, its users' passkeys
(bound to the host as RP ID) no longer work — users sign in with a password
or a linked identity and enrol new ones (a passkey-only user needs a password
reset by another Global Admin) — and relying parties registered in the system
tenant, and upstream identity providers holding its federation callback URL,
must be updated to the new host. Roll the
change out with every replica on the new value (a replica still on the old
one refuses to start once the rename committed); the flag is a no-op once the
slugs agree. Every slug the system tenant gives up stays reserved for good:
the rename records it in `retired_tenant_slugs` in the same transaction, so
no regular tenant can claim the host and issuer its former users, relying
parties and upstream IdPs still know (creating one is a 400 `reserved`,
startup refuses an enabled tenant holding one — e.g. created before this
check existed — and such a tenant is never served; disable it to start).
The system tenant itself may move back to a slug it gave up. The table is
append-only (its one writer, `directory::retired_slugs`, only inserts;
don't edit it by hand) and holds only the system tenant's slugs (a
composite FK to the system tenant's `(id, system_slot)`).
An enabled regular tenant on a retired slug makes startup refuse to run
until it is disabled or renamed.

<a id="apex-tenant"></a>**Apex tenant.** By default the apex (`PUBLIC_URL`
itself) only redirects `GET /` to the system tenant's admin center. One
regular tenant can be served there instead — e.g. the production tenant at
`https://id.example.com` rather than `https://prod.id.example.com`: the
tenant whose stored placement (`tenants.placement`) is `apex` (at most one;
the schema's UNIQUE `apex_slot` enforces it). That tenant then lives **only**
on the apex: its issuer, discovery, JWKS, every protocol, login and
management endpoint, the SPA (`/`, `/login`, `/logout`, `/device`,
`/myaccount`, `/admin`), its cookies (host-only, so they stay on the apex),
the login API's CSRF origin, CORS, back-channel logout `iss`, federation
callback URL (`{PUBLIC_URL}/federation/callback`), email / notice links and
its passkey RP ID (the apex host) all use the apex origin, and its old
subdomain answers 404. Other tenants, the system tenant included, stay on
their subdomains; `/telegram/webhook` stays a reserved apex path and the
probes answer on any host. The apex tenant can't be disabled (403); a
disabled one (by hand) is simply not served.

A placement is fixed once stored; until the tenants API can set it, a
tenant becomes the apex tenant through **`APEX_TENANT=<slug>`, adopted
once**: at startup, if it is set and no tenant is `apex` yet, that tenant
(which must exist, be enabled, be a regular tenant on its subdomain) is
stored as `apex`, startup points its built-in SPAs' redirect URIs at the
apex, records a `tenant.update` audit event (`fields: ["placement"]`,
`via: "startup"`) in that tenant's log, and a warning says the variable is
ignored from now on. On MySQL the adoption's write to the tenant row can
deadlock with a request on another replica that is inserting under that
tenant; the deadlock rolls the adoption back and fails that start, and the
next start adopts. Set to the
stored apex tenant's slug it only logs that warning; naming **another**
tenant makes startup refuse. Unsetting it no longer moves the tenant back
(that would take a placement change, which nothing offers). So create the
tenant first (with `APEX_TENANT` unset), set it on every replica for one
start, then remove it. **Moving an existing tenant to the apex changes its
issuer and origin**, with the same consequences as a
[system tenant rename](#system-tenant-slug): tokens it issued stop
validating, browser sessions stay behind, passkeys (bound to the old host as
RP ID) stop working, and relying parties and upstream identity providers
(federation callback URL) must be updated. A passkey registered on the apex
names the apex host as RP ID, which browsers would also accept on its
subdomains; the server still verifies the RP ID hash and the exact origin
per tenant, so it is only ever accepted by the apex tenant.

<a id="realm-tenants"></a>**Realm tenants.** A tenant created with
placement `apex_realm` (admin Tenants page, tenants API `placement`, `bootstrap
--tenant-placement apex_realm`) lives at `{PUBLIC_URL}/realms/{slug}`
(Keycloak-shaped issuer; clients find the endpoints by discovery): no DNS
record, wildcard certificate or ingress rule of its own, only the apex — so
a gateway in front must pass `/realms/…` on the apex host through
unchanged. Any number of realm tenants and the apex tenant (or the system
redirect) share the apex. The placement is fixed at creation.

<a id="realm-tenants-isolation"></a>**Isolation trade-offs of realm
tenants.** All realm tenants of a host share one browser origin. The server
keeps them apart where it can — per-tenant cookie names
(`__Host-oauth_sid_{slug}`, …), every lookup filtered by tenant, tokens
bound to their issuer, the strict CSP on every response
([http.md](http.md#realm-tenants)). The CSRF `Origin` check is no
separation between them: every realm tenant of a host has the same origin,
so it only stops other origins. Two things are shared by design and
accepted:

- **Passkey RP ID.** The RP ID is the host, so the passkeys of every realm
  tenant on it (and of the apex tenant) belong to the same RP: the
  device's passkey picker may list accounts of other realm tenants on that
  host. Verification stays per tenant (a passkey registered in one realm is
  unknown to the others), so this leaks account names to the device's
  user, not access ([passkeys.md](passkeys.md)).
- **The origin itself.** Same-origin script on one realm tenant's page
  reaches the others: it can read their SPA tokens from `sessionStorage`
  (per origin, so shared in the tab), and its requests to another realm
  tenant pass that tenant's CSRF check and carry its HttpOnly session
  cookie (`__Host-oauth_sid_{slug}` is host-only, not path-scoped) — so it
  can use another realm's cookie session (login API, `prompt=none`
  authorize), not just its tokens. An XSS on one realm tenant is therefore
  an XSS on every realm tenant of the host. The CSP forbids inline and
  foreign script, so this needs a bug that bypasses it.

Tenants that need strong isolation from each other (separate cookie jar,
storage and passkey RP) belong on their own host: the `subdomain` or
`custom` placement.

<a id="custom-domains"></a>**Custom domains.** A tenant created with
placement `custom` + `host` (admin Tenants page, tenants API `placement` / `host`, `bootstrap
--tenant-placement custom --tenant-host login.contoso.com`) lives at the
root of that host (issuer `https://login.contoso.com`); `custom_realm`
places it at `{host}/realms/{slug}` instead. One host may carry one `custom`
tenant and any number of `custom_realm` tenants (the realm isolation
trade-offs above apply to them). The host is a lower-case DNS name (IDN as
punycode), no port, at least two labels, and neither `PUBLIC_URL`'s host nor
a name under it (those are the derived placements); it is fixed at
creation, and a second `custom` tenant on a host → 409. Scheme and port
follow `PUBLIC_URL`: with `PUBLIC_URL=https://id.example.com:8443` the
tenant is `https://login.contoso.com:8443`. There is **no ownership proof**:
the system admin is trusted to name only hosts the deployment serves.
**DNS, TLS and ingress are ops' job**, nothing in the server provisions
them: point the name (CNAME / A) at the load balancer, give the ingress a
rule for that host passing the original `Host` through (the server never
reads `X-Forwarded-Host`), and a certificate for it (e.g. cert-manager with
an HTTP-01 issuer, one `Certificate` / ingress TLS entry per custom host; the
wildcard certificate of `*.{PUBLIC_URL host}` does not cover it). Until all
three exist the tenant is simply unreachable. A request for a host no tenant
has is 404. Changing `PUBLIC_URL` so that a custom host becomes its host or a
name under it would put two tenants on one issuer: requests for that host
then reach the apex or the subdomain tenant of its first label, while the
custom tenant still names it as its issuer, origin and RP ID — relying
parties set up for the custom tenant would fetch the other tenant's
discovery and JWKS and accept its tokens. So startup refuses to run with
such a tenant enabled (naming `slug (host)`; disable it or restore
`PUBLIC_URL`), the tenants API refuses re-enabling one (400) and tenancy
never serves one.

**Database.** `DATABASE_URL`'s scheme picks the backend: `postgres://`
(PostgreSQL), `mysql://` (MySQL 8, below) or `sqlite://` (SQLite, below).
One PostgreSQL (or MySQL) database shared by
all replicas; it holds all state (sessions, codes, login transactions, rate
limits), so the app is otherwise stateless and needs no sticky sessions or
volumes. The
`DATABASE_URL` role needs DDL rights on it: every replica runs pending migrations on
startup, all in one transaction holding the `migrations` row of the
`locks` table (created by the first start; [architecture.md](architecture.md#locks-dblock-dblocks)), so
concurrent starts serialize and a failed migration rolls back and exits
non-zero. There is no separate migration job. A migration that can refuse
existing data is listed under [Upgrade notes](#upgrade-notes): run its
pre-check before rolling out, or the new pods crash-loop until the data is
fixed (the old ones keep serving).

**Replicas.** Any number of replicas is safe on PostgreSQL, and two or more (with a
disruption budget keeping one available) avoid downtime on rollouts and node
drains. Background jobs (key rotation, cleanup, outbox delivery) take a
per-run named lock (a `locks` row, `SKIP LOCKED`), so only one replica does
each run.

**SQLite: single instance only.** `DATABASE_URL=sqlite:///var/lib/oauth/oauth.db`
(absolute path; created on first start, migrated like Postgres) suits a
small deployment: exactly ONE `oauth serve`, ever — no second replica and no
rolling update with two pods overlapping (Kubernetes: `replicas: 1`,
strategy `Recreate`). SQLite has no row locks, so writers are serialized
instead (every write transaction is `BEGIN IMMEDIATE`, waiting up to 10 s
for the current writer), and the jobs' leader locks are no-ops: a second
`serve` would run every job twice. One-off `oauth bootstrap` / `apply` on the
same host and file are fine (SQLite's file lock serializes them with
`serve`). Put the file and its `-wal` / `-shm` siblings on a
persistent volume (not NFS) writable by uid 10001; back up with
`sqlite3 oauth.db ".backup backup.db"` (or stop the server and copy all
three files). Foreign keys are enforced and WAL is on. Search fields match
non-ASCII letters case-sensitively (SQLite's `LOWER` folds ASCII only). A
0.3.0 deployment is always Postgres: there is no conversion to SQLite.

### MySQL

`DATABASE_URL=mysql://oauth:…@db:3306/oauth`: MySQL 8.0 or newer (CI runs
8.4; MariaDB is refused), any number of replicas as with Postgres. Startup
(`db::mysql`) refuses a server that doesn't meet these:

- **The database's collation is `utf8mb4_0900_bin`:** `CREATE DATABASE
  oauth CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin`. Tables take it at
  creation, and it decides what unique keys and lookups (client IDs, slugs,
  identifier URIs, redirect URIs) treat as equal: the server default
  `utf8mb4_0900_ai_ci` ignores case and accents, `utf8mb4_bin` trailing
  spaces. Case-insensitive matching (emails, group names) uses stored folded
  keys, as on every backend.
- **`sql_mode` includes `TIME_TRUNCATE_FRACTIONAL`** (server option, e.g.
  `--sql-mode=` 8.4's default list plus it, as the Makefile's
  `MYSQL_SQL_MODE`; a parameter group on a managed service). Timestamps
  are whole seconds on MySQL (the portable column type carries no
  precision); MySQL would round a fraction up, stamping rows a moment in the
  future, so a message queued "now" wouldn't be due and an expiry set to
  "now" wouldn't have passed.
- The user needs DDL rights on the database (migrations), as on Postgres.

Further notes:

- **TLS.** sqlx uses TLS when the server offers it; verify it with
  `?ssl-mode=verify_identity&ssl-ca=/path/ca.pem`. The image is built
  without sqlx's RSA support (the `rsa` crate has RUSTSEC-2023-0071), so a
  `caching_sha2_password` login over plain TCP fails whenever the server's
  password cache is cold (after a restart). Use TLS.
- **Migrations and replicas.** MySQL commits implicitly around every DDL
  statement, so migrations can't share a transaction with their lock. The
  `migrations` lock row is held instead by a separate guard transaction for
  the whole run — replicas starting together still migrate one at a time,
  and the second finds nothing pending. But a migration that fails halfway
  is not rolled back: the statements before the failure stay (the version
  is recorded only on success), and the next start fails on them. Back up
  before upgrading, and on a failed migration restore the backup (or undo
  the partial migration by hand) before starting again.
- **Timestamps** are `TIMESTAMP` columns, stored in UTC (sqlx sets the
  session time zone to `+00:00`) and limited to 2038-01-19. The application
  writes nothing more than two years ahead (client secrets: 730 days at
  most); a later release moves MySQL to wider columns well before that.
  Second precision means ordering ties inside one second fall back to the
  UUIDv7 ids.
- **Isolation.** Transactions run at `READ COMMITTED` (set per transaction;
  the server default `REPEATABLE READ` would hide commits the locking
  protocols rely on).
- A 0.3.0 deployment is always Postgres: there is no conversion to MySQL.

## CI jobs

| Job | Runs on | Does |
|---|---|---|
| `gate` | PR, push to `main`, `v*` tag | `make lint`, `make test` without the SQLite and MySQL runs (`test-unit test-integration web-test`, Postgres via testcontainers), `make web-build` |
| `sqlite` | same, beside `gate` | `make test-integration-sqlite`: the whole integration suite on SQLite (reads `gate`'s Rust cache, never saves) |
| `mysql` | same, beside `gate` | `make test-integration-mysql`: the whole integration suite on a throwaway MySQL 8.4 container (same cache rule) |
| `docker` | same | builds the `Dockerfile` (no push), writes the GHA layer cache |
| `publish` | push to `main`, `v*` tag (this repo only, never PRs) | after `gate` + `sqlite` + `mysql` + `docker`: builds and pushes |

Runs are serialised per ref (`concurrency: ci-<ref>`), so images are
published in push order. A new push to a PR cancels its running
run. On `main` and tags at most one run waits behind the running one: a newer
push supersedes that pending run, so not every push to `main` gets a gate run
or a `:sha-` image.

Image tags:

- push to `main` → `:main`, `:sha-<7-char commit>` and
  `:main-<YYYYMMDDHHmmss>`, built from the GHA layer cache the `docker` job
  just wrote. The timestamp is the commit's committer time in UTC, so a re-run
  republishes the same tag and newer `main` commits sort after older ones
  (the job fails if `HEAD`'s committer time is earlier than its parent's).
  Test follows the newest of these tags.
- tag `vX.Y.Z` → `:X.Y.Z` only, built with `no-cache`. The GHA cache is
  ref-isolated (a PR's cache is visible only to that PR), so this is defence in
  depth: a release is a clean build that never reuses layers written by other
  runs, including `main` runs a compromised action or dependency could have
  poisoned. Before
  anything is pushed the job fails unless:
  - `X.Y.Z` equals `[workspace.package] version` in the root `Cargo.toml`;
  - the tagged commit is on `main` (`git merge-base --is-ancestor`);
  - `:X.Y.Z` does not exist in GHCR yet (release tags are never overwritten;
    any registry answer other than 404 also fails the job).

No `:latest`. Images carry the OCI labels from `docker/metadata-action`
(`org.opencontainers.image.source`, `revision`, `version`, `created`, …).

### Build version and commit

`docker` and `publish` pass `--build-arg GIT_SHA=${{ github.sha }}`; the
Dockerfile turns it into the `GIT_SHA` env of the `cargo build`, and
`crates/server/build.rs` bakes its first 12 hex digits into the binary (the
build context has no `.git`, so an image built without the arg reports
`unknown`; `make docker` passes the checkout's HEAD). Outside Docker,
`build.rs` falls back to `git rev-parse --short=12 HEAD`, then `unknown`.

Local builds (`make build`, `make run`, any deployment built from a checkout
without `GIT_SHA`) therefore take the commit from `git`. `build.rs` reruns
when HEAD moves: it watches `HEAD`, `packed-refs`, the reflog `logs/HEAD`
and the branch's loose ref (all via `git rev-parse --git-path`, so linked
worktrees work). The reflog is what catches a commit or fast-forward on a
branch whose ref `git gc` / `pack-refs` had packed; without a live reflog
(no `logs/HEAD`, or `core.logAllRefUpdates=false`) the script watches the not
yet existing loose ref instead, which makes cargo rerun it on every build
while the branch stays packed. The same holds under the `reftable` ref
backend, where none of those files but `HEAD` exist: the script reruns on
every build (cheap, and the commit is always right). `crates/server/build/git.rs` holds that logic (the
library's unit tests include it).
The workspace version and that commit show up in:

- `oauth --version` → `oauth X.Y.Z (<commit>)`;
- the `serve` startup log (`version`, `commit` fields);
- the metric `oauth_build_info{version="X.Y.Z",commit="<commit>"} 1` on
  `METRICS_ADDR` — one series, both labels build constants;
- the SPA footer (`vX.Y.Z · <commit>`), from the `oauth-build` `<meta>` the
  server writes into `index.html`, so it always names the serving binary.

## Environments

| Environment | URL | Argo CD Application | Image |
|---|---|---|---|
| test | https://test.oauth.cz (namespace `services`) | `oauth-test` | newest `:main-<YYYYMMDDHHmmss>` |
| production | https://oauth.cz (namespace `services`) | `oauth` | newest `:X.Y.Z` (release tags only) |

Both are Applications of chart `oauth` in `Sourcelab/deploy` (automated sync
with prune and self-heal). Argo CD Image Updater watches GHCR (package webhook
of this repo, plus polling) and sets the newest allowed tag on the Application;
Argo then rolls the Deployment. Nothing in this repository deploys, and nobody
should `kubectl set image` either: Argo's self-heal reverts it. To pin or roll
back, follow *Pin or roll back* in the deploy repo's README. Argo CD's own
sign-in goes through production, so a broken production rollout is fixed with
`kubectl` against the Application, not the Argo UI.

## Repository setup (one-time, by an admin)

### Release tag ruleset

Only admins may create `v*` tags, and nobody may move or delete one:

```sh
gh api -X POST repos/xmiksay/oauth/rulesets --input - <<'EOF'
{
  "name": "release tags",
  "target": "tag",
  "enforcement": "active",
  "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
  "rules": [{"type": "creation"}, {"type": "update"}, {"type": "deletion"}],
  "bypass_actors": [
    {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}
  ]
}
EOF
```

`creation` limits tag creation to the bypass list (repository role 5 =
Admin). Update and deletion are blocked for everyone else. Admins can still
bypass them, so do not move a pushed tag: CI refuses to republish an existing
`:X.Y.Z` anyway.

### Make the package public

New GHCR packages are private, and the cluster pulls (and Image Updater
lists tags) without credentials. So right after the first `main` publish
creates the package, and before any cluster can pull it, make it public:
GitHub → the `oauth` package → *Package settings* → *Change visibility* →
Public. (Also check *Manage Actions access* lists `xmiksay/oauth` with write
access.)

Push the first `v*` tag only after a `main` publish has created the package.
Before that, the release tag's registry check fails closed (403); re-run it
once `main` has published.

### Package webhook

Image Updater learns about a pushed image from this repository's `package`
webhook, which `make argocd-github-hooks` in `Sourcelab/ansible` creates (its
secret never leaves that repo's vault); without it, Image Updater still finds
new tags on its polling interval. The repository needs no Actions secrets and
no deployment environment: CI only reads code and writes packages.

## Release procedure

1. On a branch, bump `version` under `[workspace.package]` in `Cargo.toml`,
   run `make build` (or `cargo check`) to update `Cargo.lock` (it records the
   workspace version and the Dockerfile builds with `--locked`), and commit
   both in the same PR; merge it to `main`.
2. As an admin, tag the merged commit on `main` and push the tag:

   ```sh
   git tag -a vX.Y.Z -m vX.Y.Z
   git push origin vX.Y.Z
   ```

3. Wait for `publish` to push `ghcr.io/xmiksay/oauth:X.Y.Z`. A mistake (wrong
   version, commit not on `main`, version already published) fails before
   pushing: fix it and release the next version rather than moving the tag.
4. Nothing else: Argo CD Image Updater sees the new `X.Y.Z` (GHCR webhook or
   its polling) and Argo rolls production out. Follow it in Argo CD
   (Application `oauth`) or with
   `kubectl -n services rollout status deployment/oauth`. Run any pre-check
   from [Upgrade notes](#upgrade-notes) **before** pushing the tag.

## Upgrade notes

### Upgrading to 0.5.0 (stored tenant placement, migration `m20261207_000003_tenant_placement`)

The migration adds `tenants.placement` (every existing tenant becomes
`subdomain`), `tenants.host` and the slot columns `apex_slot` /
`custom_slot`; nothing changes for a deployment without `APEX_TENANT`. With
`APEX_TENANT` set, the first start of this version stores that tenant as the
`apex` tenant (same checks as before: it must exist, be enabled and not be
the system tenant) and logs a warning that the variable is now ignored —
remove it from the deployment afterwards. Keeping it is harmless while it
names the same tenant, but changing it to another tenant makes startup
refuse, and unsetting it no longer moves the tenant back to its subdomain
([apex tenant](#apex-tenant)). No pre-check is needed.

### Upgrading to 0.4.0

0.4.0 replaces the 27 Postgres-only migrations of 0.3.0 with one
dialect-neutral baseline (`m20261205_000001_baseline`; why and how:
`crates/migration/src/lib.rs`). Its schema differs from 0.3.0's — string
lists are JSON arrays, case-insensitive uniqueness uses stored key columns,
several Postgres-only CHECKs, indexes, a trigger and FK actions are gone — so
an existing database is converted **once, by hand**, with
[`docs/upgrade/0.4.0-postgres.sql`](upgrade/0.4.0-postgres.sql). A 0.4.0
replica refuses to start on an unconverted database (its error points here),
and `oauth apply` refuses to run on one; nothing is changed by either.

1. **Be on 0.3.0.** Older databases: upgrade to 0.3.0 first (with its own
   notes, below) and let it migrate. The script refuses anything but exactly
   0.3.0's migrations.
2. **Back up** the database (`pg_dump -Fc`), and keep the 0.3.0 image
   reference for a rollback (restore the dump, redeploy 0.3.0).
3. **Stop every replica** (scale the Deployment to 0, or pause Argo CD's
   rollout and scale down) — 0.3.0 can't write the converted schema, and
   0.4.0 can't start before the conversion. The script also takes 0.3.0's
   migration lock, so a 0.3.0 replica started by mistake waits; a 0.4.0 one
   refuses to start until the script committed.
4. **Run the script** as the database owner:

   ```sh
   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f docs/upgrade/0.4.0-postgres.sql
   ```

   It runs in one transaction: on any error nothing changes. It refuses a
   database already converted (running it twice is harmless) and one whose
   user emails or group names its `lower()` can't case-fold exactly like
   the server (Unicode simple case mapping, `entity::fold`): fine on a libc
   `*.UTF-8` locale other than Turkish / Azeri and on builtin `C.UTF-8`; on
   ICU or `PG_UNICODE_FAST` names containing `İ` or `Σ` must be renamed
   first; on any other locale (e.g. `C`) non-ASCII names must.
5. **Deploy 0.4.0** (scale back up). Startup finds the baseline recorded,
   creates the `locks` table, applies the migrations after the baseline
   (e.g. `m20261206_000002_application_origins`) like on any database and
   fills the CORS origin index of the existing apps.

The conversion is verified in CI (`tests/it/schema_upgrade.rs`): a 0.3.0
database with data, converted and then migrated, has exactly the schema a
fresh 0.4.0 database gets, and keeps its rows.

### Case-insensitively unique group names (0.3.0, migration `m20261121_000011_group_names`)

This release adds a unique index on group names per tenant, ignoring letter
case, so names can go in the `groups` claim. Duplicates are never renamed
for you: if two groups of one tenant differ only in case (`Ops` / `ops`), the
migration aborts, lists the colliding groups (tenant slug, name, id) in its
error and every new pod exits non-zero. Before upgrading, find them with:

```sql
SELECT t.slug, lower(g.display_name) AS name, array_agg(g.id ORDER BY g.id) AS ids
FROM groups g JOIN tenants t ON t.id = g.tenant_id
GROUP BY t.slug, g.tenant_id, lower(g.display_name)
HAVING count(*) > 1;
```

and rename all but one group of each row, through the admin UI /
`PATCH /api/v1/groups/{id}` or directly:

```sql
UPDATE groups SET display_name = '<new name>', updated_at = now() WHERE id = '<id>';
```

An empty result means the upgrade is safe. The older version keeps accepting
colliding names until the new one runs, so check again right before the
rollout; if it still fails, rename the groups it lists and let the pods
restart.
