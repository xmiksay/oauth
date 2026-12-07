//! Realm paths: `/realms/{slug}[/…]` is taken off the request before
//! routing (`app.rs` wraps the whole router in [`strip`]), so a realm
//! tenant is served by exactly the routes a host tenant is — same handlers,
//! same path extractors, same route templates in metric labels and log
//! spans (never the slug). [`super::resolve_host`] then resolves the
//! [`RealmPath`] left in the extensions instead of the host's tenant.

use axum::{
    extract::Request,
    http::{Uri, uri::PathAndQuery},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::{config::REALMS_PREFIX, error::AppError};

/// The realm slug [`strip`] took off the request's path (unvalidated: the
/// tenant lookup checks it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealmPath(pub String);

/// `(slug, rest)` of `/realms/{slug}` (rest `/`) or `/realms/{slug}/…`.
pub fn split(path: &str) -> Option<(&str, &str)> {
    let tail = path.strip_prefix(REALMS_PREFIX)?;
    let (slug, rest) = match tail.find('/') {
        Some(i) => tail.split_at(i),
        None => (tail, "/"),
    };
    (!slug.is_empty()).then_some((slug, rest))
}

/// Takes `/realms/{slug}` off the path (keeping the query and an
/// absolute-form authority) and records the slug as a [`RealmPath`]. Other
/// requests pass unchanged; one with a realm path that can't be rebuilt
/// keeps it and so matches no tenant route.
pub fn strip(mut req: Request) -> Request {
    let Some((slug, rest)) = split(req.uri().path()) else {
        return req;
    };
    let realm = RealmPath(slug.to_owned());
    let path_and_query = match req.uri().query() {
        Some(q) => format!("{rest}?{q}"),
        None => rest.to_owned(),
    };
    let mut parts = req.uri().clone().into_parts();
    parts.path_and_query = PathAndQuery::try_from(path_and_query).ok();
    if let Ok(uri) = Uri::from_parts(parts) {
        *req.uri_mut() = uri;
        req.extensions_mut().insert(realm);
    }
    req
}

/// For routes no tenant has (the probes): a realm path is 404 there.
pub async fn outside_realms(req: Request, next: Next) -> Response {
    if req.extensions().get::<RealmPath>().is_some() {
        return AppError::NotFound.into_response();
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use axum::body::Body;

    use super::*;

    #[test]
    fn realm_paths_split() {
        assert_eq!(split("/realms/acme"), Some(("acme", "/")));
        assert_eq!(split("/realms/acme/"), Some(("acme", "/")));
        assert_eq!(
            split("/realms/acme/oauth2/token"),
            Some(("acme", "/oauth2/token"))
        );
        for path in [
            "/realms/",
            "/realms",
            "/realms//x",
            "/realm/acme",
            "/x/realms/acme",
            "/",
        ] {
            assert_eq!(split(path), None, "{path}");
        }
    }

    fn stripped(uri: &str) -> (String, Option<RealmPath>) {
        let req = strip(Request::get(uri).body(Body::empty()).unwrap());
        (
            req.uri().to_string(),
            req.extensions().get::<RealmPath>().cloned(),
        )
    }

    #[test]
    fn strip_keeps_query_and_authority() {
        let acme = Some(RealmPath("acme".into()));
        assert_eq!(
            stripped("/realms/acme/oauth2/authorize?a=1&b=2"),
            ("/oauth2/authorize?a=1&b=2".into(), acme.clone())
        );
        assert_eq!(stripped("/realms/acme"), ("/".into(), acme.clone()));
        assert_eq!(
            stripped("https://id.example.com/realms/acme/x"),
            ("https://id.example.com/x".into(), acme)
        );
        assert_eq!(stripped("/oauth2/token"), ("/oauth2/token".into(), None));
        assert_eq!(stripped("/realms/"), ("/realms/".into(), None));
    }
}
