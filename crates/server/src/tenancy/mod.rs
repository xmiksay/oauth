//! Tenant resolution from the request host and path, by the tenants'
//! stored placement: a `subdomain` tenant `t` lives only at
//! `t.{PUBLIC_URL host}[:port]`, the `apex` tenant only on the apex root,
//! an `apex_realm` tenant `t` only under `/realms/t` of the apex (with the
//! prefix stripped before routing by [`realm::strip`], so every route is
//! the same for both), a `custom` tenant only on the root of its host, a
//! `custom_realm` tenant `t` only under `/realms/t` of its host (any other
//! host on `PUBLIC_URL`'s port, looked up exactly, case-folded). Without an
//! `apex` tenant the apex root only redirects to the system tenant's admin
//! portal; a custom host without a `custom` tenant has no root at all.
//! Only the apex receives the Telegram webhook (which belongs to no
//! tenant). `X-Forwarded-Host` /
//! `Forwarded` are ignored on purpose: the issuer is derived from the host,
//! and a client that could pick it would mint itself another tenant's
//! origin.

pub mod realm;

use std::sync::Arc;

use anyhow::Context;
use axum::{
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, Method, Uri, header, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use entity::{enums::TenantPlacement, tenants};
use sea_orm::{ColumnTrait, Condition, EntityTrait, QueryFilter};

use crate::{
    app::AppState,
    config::HostKind,
    directory::{self, slug},
    error::AppError,
    oidc::redirect,
    telegram::webhook,
};

pub use realm::RealmPath;

/// The active tenant whose address (host, and realm path) the request was
/// sent to, with its base URL (`Config::tenant_base_url`). Unknown and
/// disabled tenants are indistinguishable (404). Resolved once per request
/// by [`resolve_host`] and kept in the request
/// extensions.
#[derive(Clone, Debug)]
pub struct Tenant {
    row: Arc<tenants::Model>,
    base_url: Arc<str>,
    base_path: Arc<str>,
}

impl Tenant {
    /// Base URL (= issuer): origin, plus `/realms/{slug}` for a realm.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Path of the base URL (`Config::tenant_base_path`), which the
    /// tenant's routes are served under: `/realms/{slug}` or empty.
    pub fn base_path(&self) -> &str {
        &self.base_path
    }
}

impl std::ops::Deref for Tenant {
    type Target = tenants::Model;

    fn deref(&self) -> &tenants::Model {
        &self.row
    }
}

impl FromRequestParts<AppState> for Tenant {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _: &AppState) -> Result<Self, AppError> {
        // Set by `resolve_host`; a route outside it has no tenant.
        parts
            .extensions
            .get::<Tenant>()
            .cloned()
            .ok_or(AppError::NotFound)
    }
}

/// Classifies the request authority. An absolute-form target or an HTTP/2
/// `:authority` wins over `Host` (RFC 9112 §3.2.2).
fn host_kind(state: &AppState, uri: &Uri, headers: &HeaderMap) -> HostKind {
    uri.authority()
        .map(|a| a.as_str())
        .or_else(|| headers.get(header::HOST)?.to_str().ok())
        .map_or(HostKind::Foreign, |a| state.config.public_url.host_kind(a))
}

/// The tenant matching `filter` that the host may serve, if any (enabled or
/// not, see [`servable`]).
async fn find(state: &AppState, filter: Condition) -> Result<Option<tenants::Model>, AppError> {
    Ok(tenants::Entity::find()
        .filter(filter)
        .filter(directory::servable_tenant())
        .one(&state.db)
        .await
        .context("looking up tenant")?)
}

/// Startup refuses enabled tenants with a now-invalid or retired slug or
/// custom host; this also covers one re-enabled at runtime (`www` must never
/// serve a sign-in page, nor a regular tenant a former system issuer, nor two
/// tenants one issuer).
fn servable(state: &AppState, t: &tenants::Model) -> bool {
    let config = &state.config;
    !t.disabled
        && (t.is_system || slug::validate(&t.slug, &config.system_tenant_slug).is_ok())
        && directory::host_still_valid(&config.public_url, t.placement, t.host.as_deref())
}

/// Runs `req` with `tenant` resolved, or 404 when it can't be served.
async fn serve(
    state: &AppState,
    tenant: Result<Option<tenants::Model>, AppError>,
    mut req: Request,
    next: Next,
) -> Response {
    match tenant {
        Ok(Some(tenant)) if servable(state, &tenant) => {
            let base_url = state.config.tenant_base_url(&tenant).into();
            let base_path = state.config.tenant_base_path(&tenant).into();
            let row = Arc::new(tenant);
            let tenant = Tenant {
                row,
                base_url,
                base_path,
            };
            req.extensions_mut().insert(tenant);
            next.run(req).await
        }
        Ok(_) => AppError::NotFound.into_response(),
        Err(err) => err.into_response(),
    }
}

/// Gate in front of every tenant route: a realm path (see [`realm`]) gets
/// its realm tenant; otherwise a tenant host gets its
/// `subdomain` tenant resolved into a [`Tenant`]; the apex its `apex`
/// tenant (whose subdomain is 404, so it has exactly one origin); a custom
/// host its `custom` tenant. The apex passes the Telegram webhook on
/// (without a tenant); without an `apex` tenant it answers `GET /` with a
/// redirect to the system admin portal. Everything else is 404.
pub async fn resolve_host(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if let Err(err) = single_host(req.headers()) {
        return err.into_response();
    }
    if let Some(realm) = req.extensions().get::<RealmPath>().cloned() {
        return resolve_realm(&state, &realm, req, next).await;
    }
    let webhook = req.uri().path() == webhook::PATH;
    match host_kind(&state, req.uri(), req.headers()) {
        HostKind::Tenant(_) | HostKind::Custom(_) if webhook => AppError::NotFound.into_response(),
        HostKind::Tenant(slug) => {
            let filter = Condition::all()
                .add(tenants::Column::Slug.eq(slug))
                .add(tenants::Column::Placement.eq(TenantPlacement::Subdomain));
            let tenant = find(&state, filter).await;
            serve(&state, tenant, req, next).await
        }
        HostKind::Custom(host) => {
            // The slot (UNIQUE, indexed) holds the host of `custom` rows only.
            let filter = Condition::all().add(tenants::Column::CustomSlot.eq(host));
            let tenant = find(&state, filter).await;
            serve(&state, tenant, req, next).await
        }
        HostKind::Apex if webhook => next.run(req).await,
        HostKind::Apex => {
            // The slot (UNIQUE, indexed), not `placement`: at most one row.
            let filter = Condition::all().add(tenants::Column::ApexSlot.eq(true));
            match find(&state, filter).await {
                Ok(None)
                    if req.uri().path() == "/"
                        && matches!(*req.method(), Method::GET | Method::HEAD) =>
                {
                    let admin = format!("{}/admin", state.config.system_tenant_base_url());
                    redirect::found(&admin)
                }
                apex => serve(&state, apex, req, next).await,
            }
        }
        HostKind::Foreign => AppError::NotFound.into_response(),
    }
}

/// Proxies and servers may disagree on which of several `Host`s counts
/// (RFC 9112 §3.2: such a request is invalid), so none is believed.
fn single_host(headers: &HeaderMap) -> Result<(), AppError> {
    match headers.get_all(header::HOST).iter().nth(1) {
        Some(_) => Err(AppError::BadRequest("more than one Host header".into())),
        None => Ok(()),
    }
}

/// A request `realm::strip` took off `/realms/{slug}`: served by that
/// slug's realm tenant on the request's host (`apex_realm` on the apex,
/// `custom_realm` on its custom host), or 404. A subdomain host has no
/// realms: its `/realms/…` is 404 like any unknown path.
async fn resolve_realm(state: &AppState, realm: &RealmPath, req: Request, next: Next) -> Response {
    if slug::validate_format(&realm.0).is_err() || req.uri().path() == webhook::PATH {
        return AppError::NotFound.into_response();
    }
    let on_host = match host_kind(state, req.uri(), req.headers()) {
        HostKind::Apex => {
            Condition::all().add(tenants::Column::Placement.eq(TenantPlacement::ApexRealm))
        }
        HostKind::Custom(host) => Condition::all()
            .add(tenants::Column::Placement.eq(TenantPlacement::CustomRealm))
            .add(tenants::Column::Host.eq(host)),
        HostKind::Tenant(_) | HostKind::Foreign => return AppError::NotFound.into_response(),
    };
    let filter = on_host.add(tenants::Column::Slug.eq(realm.0.as_str()));
    let tenant = find(state, filter).await;
    serve(state, tenant, req, next).await
}
