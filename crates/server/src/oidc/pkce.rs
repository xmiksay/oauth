//! PKCE (RFC 7636), S256 only — `plain` is refused for every client.

use aws_lc_rs::digest::{SHA256, digest};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::secret::ct_eq;

/// An S256 challenge is base64url(SHA-256) without padding: exactly 43 chars.
pub fn valid_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// RFC 7636 §4.1: 43–128 characters of `[A-Za-z0-9-._~]`.
pub fn valid_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

pub fn challenge_for(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()))
}

pub fn verify_s256(verifier: &str, challenge: &str) -> bool {
    valid_verifier(verifier) && ct_eq(challenge_for(verifier).as_bytes(), challenge.as_bytes())
}

/// The authorization request's challenge: `None` only when the client opted
/// out of PKCE and sent none. A challenge that IS sent is checked in full
/// either way, and `code_challenge_method` without a challenge is refused.
pub fn request_challenge<'a>(
    challenge: Option<&'a str>,
    method: Option<&str>,
    required: bool,
) -> Result<Option<&'a str>, &'static str> {
    if challenge.is_none() && method.is_none() && !required {
        return Ok(None);
    }
    let Some(challenge) = challenge.filter(|c| valid_challenge(c)) else {
        return Err("a valid PKCE code_challenge is required");
    };
    if method != Some("S256") {
        return Err("code_challenge_method must be S256");
    }
    Ok(Some(challenge))
}

/// Token-side PKCE check of an authorization code. A code issued without a
/// challenge (stored empty) refuses any `code_verifier` (downgrade
/// protection, RFC 9700 §2.1.1) and is redeemable only while the client
/// still opts out of PKCE.
pub fn verify_code(
    challenge: &str,
    verifier: Option<&str>,
    required: bool,
) -> Result<(), PkceError> {
    match (challenge.is_empty(), verifier) {
        (false, Some(verifier)) if verify_s256(verifier, challenge) => Ok(()),
        (false, Some(_)) => Err(PkceError::Failed),
        (false, None) => Err(PkceError::MissingVerifier),
        (true, Some(_)) => Err(PkceError::UnexpectedVerifier),
        (true, None) if required => Err(PkceError::Failed),
        (true, None) => Ok(()),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum PkceError {
    MissingVerifier,
    UnexpectedVerifier,
    Failed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_challenge_rules() {
        let s256 = Some("S256");
        assert_eq!(
            request_challenge(Some(CHALLENGE), s256, true),
            Ok(Some(CHALLENGE))
        );
        assert_eq!(
            request_challenge(Some(CHALLENGE), s256, false),
            Ok(Some(CHALLENGE))
        );
        assert!(request_challenge(None, None, true).is_err());
        assert_eq!(request_challenge(None, None, false), Ok(None));
        // Opting out never relaxes what is sent.
        assert!(request_challenge(Some("abc"), s256, false).is_err());
        assert!(request_challenge(Some(CHALLENGE), Some("plain"), false).is_err());
        assert!(request_challenge(Some(CHALLENGE), None, false).is_err());
        assert!(request_challenge(None, s256, false).is_err());
    }

    #[test]
    fn verify_code_rules() {
        assert_eq!(verify_code(CHALLENGE, Some(VERIFIER), true), Ok(()));
        assert_eq!(verify_code(CHALLENGE, Some(VERIFIER), false), Ok(()));
        let wrong = format!("{}x", &VERIFIER[..42]);
        assert_eq!(
            verify_code(CHALLENGE, Some(&wrong), false),
            Err(PkceError::Failed)
        );
        assert_eq!(
            verify_code(CHALLENGE, None, false),
            Err(PkceError::MissingVerifier)
        );
        assert_eq!(
            verify_code("", Some(VERIFIER), false),
            Err(PkceError::UnexpectedVerifier)
        );
        assert_eq!(
            verify_code("", Some(""), false),
            Err(PkceError::UnexpectedVerifier)
        );
        assert_eq!(verify_code("", None, false), Ok(()));
        // The client turned PKCE back on after the code was issued.
        assert_eq!(verify_code("", None, true), Err(PkceError::Failed));
    }

    // RFC 7636 Appendix B.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    #[test]
    fn rfc7636_vector() {
        assert_eq!(challenge_for(VERIFIER), CHALLENGE);
        assert!(valid_challenge(CHALLENGE));
        assert!(verify_s256(VERIFIER, CHALLENGE));
    }

    #[test]
    fn rejects_wrong_or_malformed_verifiers() {
        let other = format!("{}x", &VERIFIER[..42]);
        assert!(!verify_s256(&other, CHALLENGE));
        assert!(!verify_s256("short", &challenge_for("short")));
        let too_long = "a".repeat(129);
        assert!(!verify_s256(&too_long, &challenge_for(&too_long)));
        let bad_chars = format!("{}+", &VERIFIER[..42]);
        assert!(!valid_verifier(&bad_chars));
        // `plain` would mean challenge == verifier; never accepted.
        assert!(!verify_s256(VERIFIER, VERIFIER));
    }

    #[test]
    fn challenge_shape() {
        assert!(!valid_challenge("abc"));
        assert!(!valid_challenge(&format!("{}=", &CHALLENGE[..42])));
    }
}
