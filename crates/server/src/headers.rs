//! Small HTTP header helpers shared by the protocol and login endpoints.

use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use tower_http::set_header::SetResponseHeaderLayer;

/// True if the request's media type (parameters ignored) is `mime`.
pub fn content_type_is(headers: &HeaderMap, mime: &str) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| m.trim().eq_ignore_ascii_case(mime))
}

/// The strict policy sent on every response. The only HTML the server
/// produces is the SPA's `index.html` (`spa`), whose Vite build loads one
/// external module script and stylesheet from `/assets/` and has no inline
/// script, style or `style=""` attribute, so nothing needs `unsafe-*`.
/// No directive is widened for a flow: leaving the SPA (a client's redirect
/// URI, an upstream IdP, a post-logout redirect) is a top-level
/// `location.assign`, which CSP doesn't govern; every SPA form is handled in
/// script (`fetch`, same origin), so `form-action 'self'` never meets a
/// cross-origin redirect; passkey ceremonies are `navigator.credentials` calls.
/// `img-src data:` is for the empty favicon (`<link rel="icon" href="data:,">`).
/// Non-HTML responses get it too: harmless there, and it still protects a
/// JSON body a browser is tricked into rendering as a document.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; \
    style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; \
    base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

/// App-wide response headers: the strict CSP above (which also forbids
/// framing; `X-Frame-Options` for browsers without `frame-ancestors`), and
/// URLs carrying codes or transaction ids must not leak through `Referer`.
/// Applied only when a handler didn't set the header itself.
pub fn security_layers() -> [SetResponseHeaderLayer<HeaderValue>; 3] {
    let layer = |name: HeaderName, value: &'static str| {
        SetResponseHeaderLayer::if_not_present(name, HeaderValue::from_static(value))
    };
    [
        layer(header::X_FRAME_OPTIONS, "DENY"),
        layer(header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY),
        layer(header::REFERRER_POLICY, "no-referrer"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_type_detection() {
        let mut h = HeaderMap::new();
        assert!(!content_type_is(&h, "application/json"));
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("Application/JSON; charset=utf-8"),
        );
        assert!(content_type_is(&h, "application/json"));
        assert!(!content_type_is(&h, "application/x-www-form-urlencoded"));
    }

    fn directives() -> Vec<(&'static str, Vec<&'static str>)> {
        CONTENT_SECURITY_POLICY
            .split(';')
            .map(|d| {
                let mut parts = d.split_whitespace();
                (parts.next().unwrap_or_default(), parts.collect())
            })
            .collect()
    }

    #[test]
    fn csp_is_the_strict_baseline() {
        let expected: Vec<(&str, Vec<&str>)> = vec![
            ("default-src", vec!["'self'"]),
            ("script-src", vec!["'self'"]),
            ("style-src", vec!["'self'"]),
            ("img-src", vec!["'self'", "data:"]),
            ("connect-src", vec!["'self'"]),
            ("object-src", vec!["'none'"]),
            ("base-uri", vec!["'none'"]),
            ("frame-ancestors", vec!["'none'"]),
            ("form-action", vec!["'self'"]),
        ];
        assert_eq!(directives(), expected);
    }

    #[test]
    fn csp_allows_nothing_unsafe_and_is_a_valid_header() {
        assert!(!CONTENT_SECURITY_POLICY.contains("unsafe"));
        assert!(!CONTENT_SECURITY_POLICY.contains('*'));
        // The line continuations must not leave newlines or double spaces.
        assert!(!CONTENT_SECURITY_POLICY.contains("  "));
        assert!(HeaderValue::from_str(CONTENT_SECURITY_POLICY).is_ok());
    }
}
