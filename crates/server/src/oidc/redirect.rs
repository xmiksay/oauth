//! Redirect URI matching and building redirects with protocol parameters.

use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};

use super::error::ErrorCode;

const IP_LOOPBACK: &[&str] = &["127.0.0.1", "[::1]"];
const WITH_LOCALHOST: &[&str] = &["127.0.0.1", "[::1]", "localhost"];

/// The hosts a plain-`http` redirect URI may name: their port is ignored at
/// the authorization request (RFC 8252 §7.3) and they are valid web origins
/// (`cors`). The IP literals always; `localhost` only for an app with
/// `allow_localhost_redirect` (RFC 8252 §8.3: it may resolve off-host).
/// The one source of the loopback rule for redirect URIs and CORS.
pub fn loopback_hosts(allow_localhost: bool) -> &'static [&'static str] {
    if allow_localhost {
        WITH_LOCALHOST
    } else {
        IP_LOOPBACK
    }
}

/// The loopback host `rest` (a URI after `http://`) starts with, if the
/// host ends there: `127.0.0.1.evil.example`, `localhost.`,
/// `localhost.evil.example` and `[::1]evil` are other hosts.
pub fn loopback_host(rest: &str, allow_localhost: bool) -> Option<&'static str> {
    loopback_hosts(allow_localhost)
        .iter()
        .copied()
        .find(|host| {
            rest.strip_prefix(host)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with([':', '/', '?']))
        })
}

/// An `http://localhost[:port]…` URI: registrable only with
/// `allow_localhost_redirect`.
pub fn is_http_localhost(uri: &str) -> bool {
    uri.strip_prefix("http://")
        .and_then(|rest| loopback_host(rest, true))
        == Some("localhost")
}

/// Exact string match against the registered URIs, except that a native
/// app's loopback redirect may use any port when it was registered without
/// one (`localhost` only with `allow_localhost`). Fragments are never
/// allowed.
pub fn matches_registered(registered: &[String], requested: &str, allow_localhost: bool) -> bool {
    if requested.contains('#') {
        return false;
    }
    if registered.iter().any(|r| r == requested) {
        return true;
    }
    strip_loopback_port(requested, allow_localhost)
        .is_some_and(|portless| registered.contains(&portless))
}

/// `http://127.0.0.1:53124/cb` → `http://127.0.0.1/cb`; `None` if `uri` is
/// not a loopback URI with an explicit numeric port.
fn strip_loopback_port(uri: &str, allow_localhost: bool) -> Option<String> {
    loopback_hosts(allow_localhost).iter().find_map(|host| {
        let rest = uri
            .strip_prefix("http://")?
            .strip_prefix(host)?
            .strip_prefix(':')?;
        let port_len = rest.bytes().take_while(u8::is_ascii_digit).count();
        let (port, tail) = rest.split_at_checked(port_len)?;
        let valid_port = !port.is_empty() && port.parse::<u16>().is_ok();
        let tail_ok = tail.is_empty() || tail.starts_with(['/', '?']);
        (valid_port && tail_ok).then(|| format!("http://{host}{tail}"))
    })
}

/// Appends query parameters to a (validated) redirect URI.
pub fn with_params(base: &str, params: &[(&str, &str)]) -> String {
    let mut query = form_urlencoded::Serializer::new(String::new());
    for (key, value) in params {
        query.append_pair(key, value);
    }
    let separator = if base.contains('?') { '&' } else { '?' };
    format!("{base}{separator}{}", query.finish())
}

/// RFC 6749 §4.1.2.1 error redirect (+ RFC 9207 `iss`).
pub fn error_url(
    redirect_uri: &str,
    code: ErrorCode,
    description: &str,
    state: Option<&str>,
    issuer: &str,
) -> String {
    let mut params = vec![("error", code.as_str()), ("error_description", description)];
    if let Some(state) = state {
        params.push(("state", state));
    }
    params.push(("iss", issuer));
    with_params(redirect_uri, &params)
}

/// 302 to `location` (URLs we built are always valid header values).
pub fn found(location: &str) -> Response {
    match HeaderValue::from_str(location) {
        Ok(value) => (StatusCode::FOUND, [(header::LOCATION, value)]).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(uris: &[&str]) -> Vec<String> {
        uris.iter().map(|s| (*s).to_owned()).collect()
    }

    /// Without the localhost opt-in.
    fn matches(registered: &[String], requested: &str) -> bool {
        matches_registered(registered, requested, false)
    }

    #[test]
    fn exact_match_only() {
        let r = reg(&["https://app.example/cb", "https://app.example/cb?x=1"]);
        assert!(matches(&r, "https://app.example/cb"));
        assert!(matches(&r, "https://app.example/cb?x=1"));
        for bad in [
            "https://app.example/cb/",
            "https://app.example/CB",
            "https://app.example/cb?x=2",
            "https://app.example:443/cb",
            "https://app.example/cb#frag",
            "https://evil.example/cb",
        ] {
            assert!(!matches_registered(&r, bad, true), "{bad}");
        }
    }

    #[test]
    fn loopback_any_port_when_registered_without_port() {
        let r = reg(&["http://127.0.0.1/callback", "http://[::1]/cb"]);
        assert!(matches(&r, "http://127.0.0.1:53124/callback"));
        assert!(matches(&r, "http://127.0.0.1/callback"));
        assert!(matches(&r, "http://[::1]:8080/cb"));
        assert!(!matches(&r, "http://127.0.0.1:53124/other"));
        assert!(!matches(&r, "http://127.0.0.1:99999/callback"));
        assert!(!matches(&r, "http://127.0.0.1:/callback"));
        assert!(!matches(&r, "http://localhost:8080/callback"));
        assert!(!matches(&r, "https://127.0.0.1:443/callback"));
        assert!(!matches(&r, "http://127.0.0.1:80@evil/callback"));
        // Registered with a port: only that port.
        let r = reg(&["http://127.0.0.1:8080/cb"]);
        assert!(matches(&r, "http://127.0.0.1:8080/cb"));
        assert!(!matches(&r, "http://127.0.0.1:9090/cb"));
    }

    #[test]
    fn localhost_only_when_allowed_with_the_same_rules() {
        let r = reg(&["http://localhost/cb", "http://localhost:8085/auth/callback"]);
        for (uri, ok) in [
            ("http://localhost/cb", true),
            ("http://localhost:8250/cb", true),
            ("http://localhost:8250/cb?x=1", false),
            ("http://localhost:8250/other", false),
            ("http://localhost:8085/auth/callback", true),
            ("http://localhost:9000/auth/callback", false),
            ("http://localhost.:8250/cb", false),
            ("http://localhost.evil.example:8250/cb", false),
            ("http://sub.localhost:8250/cb", false),
            ("http://localhost:8250@evil/cb", false),
            ("https://localhost:8250/cb", false),
        ] {
            assert_eq!(matches_registered(&r, uri, true), ok, "{uri}");
        }
        // Without the opt-in the port isn't ignored (and registration
        // refuses such URIs in the first place).
        assert!(!matches(&r, "http://localhost:8250/cb"));
        // The query must match, as for 127.0.0.1.
        let r = reg(&["http://localhost/cb?x=1"]);
        assert!(matches_registered(&r, "http://localhost:1234/cb?x=1", true));
        assert!(!matches_registered(&r, "http://localhost:1234/cb", true));
    }

    #[test]
    fn loopback_hosts_and_localhost_detection() {
        assert_eq!(loopback_host("127.0.0.1:80/cb", false), Some("127.0.0.1"));
        assert_eq!(loopback_host("localhost:80/cb", false), None);
        assert_eq!(loopback_host("localhost:80/cb", true), Some("localhost"));
        assert_eq!(loopback_host("localhost", true), Some("localhost"));
        assert_eq!(loopback_host("localhost?x", true), Some("localhost"));
        for other in [
            "localhost.",
            "localhost.evil",
            "localhostx",
            "localhost@evil",
        ] {
            assert_eq!(loopback_host(other, true), None, "{other}");
        }
        assert!(is_http_localhost("http://localhost:8250/cb"));
        assert!(is_http_localhost("http://localhost"));
        for not in [
            "https://localhost/cb",
            "http://127.0.0.1/cb",
            "http://localhost.evil/cb",
            "http://LOCALHOST/cb",
        ] {
            assert!(!is_http_localhost(not), "{not}");
        }
    }

    #[test]
    fn builds_query() {
        assert_eq!(
            with_params("https://a/cb", &[("code", "x y"), ("state", "s&t")]),
            "https://a/cb?code=x+y&state=s%26t"
        );
        assert_eq!(
            with_params("https://a/cb?k=v", &[("code", "c")]),
            "https://a/cb?k=v&code=c"
        );
        let url = error_url(
            "https://a/cb",
            ErrorCode::AccessDenied,
            "no",
            Some("st"),
            "https://id/t",
        );
        assert_eq!(
            url,
            "https://a/cb?error=access_denied&error_description=no&state=st&iss=https%3A%2F%2Fid%2Ft"
        );
    }
}
