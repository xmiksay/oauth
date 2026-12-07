//! Custom tenant hosts (`custom` / `custom_realm` placements): the one rule
//! for what `tenants.host` may hold, shared by every write path (tenants
//! API, bootstrap) and by request classification (`PublicUrl::host_kind`),
//! so a stored host is exactly a host requests can reach.

use super::PublicUrl;

/// A DNS name's longest spelling (RFC 1035).
const MAX_LEN: usize = 253;

/// Whether every dot-separated label of `host` is an LDH label of 1–63
/// ASCII characters (letters, digits, inner hyphens): a DNS host name, IDN
/// only as punycode (`xn--…`).
pub(super) fn ldh_labels(host: &str) -> bool {
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// WHATWG URL parsing reads a host ending in a numeric label (decimal, or
/// `0x` + hex) as IPv4 (`1.2.3`, `127.1`, `foo.0x1`), so browsers would
/// never send it as a DNS name.
pub(super) fn reads_as_ipv4(host: &str) -> bool {
    host.rsplit('.').next().is_some_and(|l| {
        let hex = l
            .strip_prefix("0x")
            .map(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
        hex.unwrap_or_else(|| l.bytes().all(|b| b.is_ascii_digit()))
    })
}

impl PublicUrl {
    /// Whether `host` is the apex or a name under it (`*.{apex}`), which
    /// only `PUBLIC_URL`-derived placements may use.
    pub(super) fn covers(&self, host: &str) -> bool {
        host == self.host()
            || host
                .strip_suffix(self.host())
                .is_some_and(|label| label.ends_with('.'))
    }

    /// Checks `host` as a custom tenant host: a lower-case ASCII DNS name
    /// (no port, no trailing dot, at least two labels, e.g. `id.acme.com`
    /// or a dev `acme.localhost`), outside the apex. The error is safe to
    /// show (`host …`).
    pub fn check_custom_host(&self, host: &str) -> Result<(), &'static str> {
        if host.is_empty() || host.len() > MAX_LEN {
            return Err("host must be 1-253 characters");
        }
        if host.contains(':') {
            return Err("host must not carry a port (the port follows PUBLIC_URL)");
        }
        if host.ends_with('.') {
            return Err("host must not end with a dot");
        }
        if host.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err("host must be lower case");
        }
        if !ldh_labels(host) {
            return Err(
                "host must be a DNS name: labels of 1-63 letters, digits and inner hyphens (IDN as punycode)",
            );
        }
        if !host.contains('.') {
            return Err("host must have at least two labels");
        }
        if reads_as_ipv4(host) {
            return Err("host must not be an IP address");
        }
        if self.covers(host) {
            return Err("host must not be PUBLIC_URL's host or a name under it");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_hosts() {
        let u = PublicUrl::parse("https://id.example.com").unwrap();
        let long = format!("{}com", "a.".repeat(125));
        assert_eq!(long.len(), MAX_LEN);
        for good in [
            "login.acme.com",
            "acme.com",
            "example.com",
            "acmeid.example.com",
            "xn--bcher-kva.example",
            "a-b.c0.test",
            "acme.localhost",
            "id.example.com.evil.test",
            &long,
        ] {
            assert_eq!(u.check_custom_host(good), Ok(()), "{good}");
        }
        for bad in [
            "",
            "localhost",
            "acme",
            "Login.acme.com",
            "login.acme.com.",
            "login.acme.com:443",
            "login..acme.com",
            ".acme.com",
            "-x.acme.com",
            "x-.acme.com",
            "x_y.acme.com",
            "bücher.example",
            "1.2.3.4",
            "acme.0x1f",
            "[::1]",
            "id.example.com",
            "acme.id.example.com",
            "a.b.id.example.com",
            &format!("{}com", "a.".repeat(126)),
            &format!("{}.com", "a".repeat(64)),
        ] {
            assert!(u.check_custom_host(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn localhost_apex() {
        let u = PublicUrl::parse("http://localhost:5173").unwrap();
        assert!(u.check_custom_host("acme.localhost").is_err());
        assert_eq!(u.check_custom_host("acme.test"), Ok(()));
    }
}
