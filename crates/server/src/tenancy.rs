//! Tenant resolution from the request host, by the tenants' stored
//! placement: a `subdomain` tenant `t` lives only at
//! `t.{PUBLIC_URL host}[:port]`, the `apex` tenant only on the apex. Without
//! one the apex only redirects to the system tenant's admin portal. (Realm
//! and custom placements are not served yet.) Either way the apex receives the Telegram webhook (which
//! belongs to no tenant). `X-Forwarded-Host` / `Forwarded` are
//! ignored on purpose: the issuer is derived from the host, and a client
//! that could pick it would mint itself another tenant's origin.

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

/// The active tenant whose host the request was sent to. Unknown and
/// disabled tenants are indistinguishable (404). Resolved once per request by
/// [`resolve_host`] and kept in the request extensions.
#[derive(Clone, Debug)]
pub struct Tenant(pub Arc<tenants::Model>);

impl std::ops::Deref for Tenant {
    type Target = tenants::Model;

    fn deref(&self) -> &tenants::Model {
        &self.0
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

/// Startup refuses enabled tenants with a now-invalid or retired slug; this
/// also covers one re-enabled at runtime (`www` must never serve a sign-in
/// page, nor a regular tenant a former system issuer).
fn servable(state: &AppState, t: &tenants::Model) -> bool {
    !t.disabled
        && (t.is_system || slug::validate(&t.slug, &state.config.system_tenant_slug).is_ok())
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
            req.extensions_mut().insert(Tenant(Arc::new(tenant)));
            next.run(req).await
        }
        Ok(_) => AppError::NotFound.into_response(),
        Err(err) => err.into_response(),
    }
}

/// Gate in front of every host-scoped route: a tenant host gets its
/// `subdomain` tenant resolved into a [`Tenant`]; the apex its `apex`
/// tenant (whose subdomain is 404, so it has exactly one origin). The apex
/// passes the Telegram webhook on (without a tenant); without an `apex`
/// tenant it answers `GET /` with a redirect to the system admin portal.
/// Everything else is 404.
pub async fn resolve_host(State(state): State<AppState>, req: Request, next: Next) -> Response {
    // Proxies and servers may disagree on which of several `Host`s counts
    // (RFC 9112 §3.2: such a request is invalid), so none is believed.
    if req.headers().get_all(header::HOST).iter().nth(1).is_some() {
        return AppError::BadRequest("more than one Host header".into()).into_response();
    }
    let webhook = req.uri().path() == webhook::PATH;
    match host_kind(&state, req.uri(), req.headers()) {
        HostKind::Tenant(_) if webhook => AppError::NotFound.into_response(),
        HostKind::Tenant(slug) => {
            let filter = Condition::all()
                .add(tenants::Column::Slug.eq(slug))
                .add(tenants::Column::Placement.eq(TenantPlacement::Subdomain));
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
