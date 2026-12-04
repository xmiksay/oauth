# CORS

Part of the [architecture](architecture.md); module `cors`, allowed origins of an
app set through `web_origins` ([api/applications.md](api/applications.md)).

Cross-origin SPAs (public client + PKCE on another host) need to read the
protocol endpoints from the browser. CORS — preflight and actual responses —
exists **only** on discovery, JWKS, `/oauth2/token`, `/oauth2/revoke` and
`/oauth2/userinfo`; never on the login API, the management API, introspection
(confidential clients only), `/oauth2/devicecode` or logout (the `POST` is the tenant's own SPA,
CSRF-checked by `Origin`; `GET` is a navigation).

- **Allowed origins of an app** = its explicit `web_origins` ∪, for a public
  client only, the origins of its `redirect_uris` (post-logout URIs don't
  count). A confidential client's redirect URIs are server-side callbacks, so
  they grant nothing. One derivation (`entity::origins::effective_origins`,
  re-exported as `cors::effective_origins`); its result is indexed in
  `application_origins` (`tenant_id`, `origin`, `application_id`; primary key
  in that order, so `(tenant_id, origin)` is an index prefix; composite FK to
  the app, cascading). Every `ActiveModel` write of an app rewrites the app's
  rows on the same transaction (`applications`' `after_save` →
  `entity::origins::sync`), so write apps only through `ActiveModel::insert`
  / `update`; startup backfills apps written before the index
  (`cors::origins::reconcile_all`). "Some app of the tenant allows it" is one
  indexed lookup on `(tenant_id, origin)`, then `cors::allows` on the matched
  apps themselves.
- **Origin format:** exactly what a browser sends — `https://host[:port]` or
  `http://127.0.0.1|[::1][:port]`, lowercase, no default port, no path,
  trailing slash, query, fragment, userinfo or wildcard (`cors::validate_origin`,
  enforced on `web_origins` input). Matching is an exact string compare, so a
  loopback redirect registered without a port yields the portless origin only
  (its any-port match at `/oauth2/authorize` doesn't extend to CORS).
- **`http://localhost`:** a public client with `allow_localhost_redirect`
  gets its `http://localhost[:port]` redirect URIs' origins exactly as the
  loopback IPs' (registered port, or the portless origin), and only while the
  setting is on. Explicit `web_origins` keep the IP-only rule
  (`http://localhost` there is 400).
- **Who may read what:** discovery, JWKS, userinfo → any origin some app of
  the tenant allows. Token / revoke → only an origin the client named in the
  request allows (Basic user name, else the form's `client_id`), whether or
  not its authentication succeeds, so an SPA can read `invalid_grant`. A
  preflight carries no body or credentials, so token / revoke preflights pass
  any origin of the tenant and the actual response is gated per client.
  Another tenant's origins mean nothing here.
- Responses always carry `Vary: Origin`; `Access-Control-Allow-Origin`
  echoes the request's `Origin` only when allowed; never
  `Access-Control-Allow-Credentials` (bearer tokens / client ids, no
  cookies). Preflights answer `204` with `Allow-Methods` (the route's),
  `Allow-Headers: authorization, content-type`, `Max-Age: 600`, or a bare
  `204` when refused. Same-origin requests (the built-in SPAs) need no CORS
  and get none. A failed origin lookup grants nothing (logged).
