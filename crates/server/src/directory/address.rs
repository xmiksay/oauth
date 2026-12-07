//! Where a new tenant is placed: its placement and, for the custom ones,
//! its host — validated once here for every path creating a tenant
//! (tenants API, bootstrap). Both are fixed after creation.

use entity::enums::TenantPlacement;
use sea_orm::ActiveEnum;

use super::DirectoryError;
use crate::config::PublicUrl;

/// Placements a tenant can be created with (`apex` only comes from the
/// startup `APEX_TENANT` adoption).
pub const CREATABLE_PLACEMENTS: [TenantPlacement; 4] = [
    TenantPlacement::Subdomain,
    TenantPlacement::ApexRealm,
    TenantPlacement::Custom,
    TenantPlacement::CustomRealm,
];

/// A new tenant's placement from its wire name (tenants API, bootstrap).
pub fn parse_placement(raw: &str) -> Result<TenantPlacement, DirectoryError> {
    CREATABLE_PLACEMENTS
        .into_iter()
        .find(|p| p.to_value() == raw)
        .ok_or_else(|| {
            DirectoryError::Invalid(
                "placement must be one of: subdomain, apex_realm, custom, custom_realm".into(),
            )
        })
}

/// A valid address for a new tenant: one of [`CREATABLE_PLACEMENTS`], with
/// a host iff the placement is a custom one, and that host passing
/// `PublicUrl::check_custom_host`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantAddress {
    placement: TenantPlacement,
    host: Option<String>,
}

impl TenantAddress {
    /// `{slug}.{apex}`: the default.
    pub const SUBDOMAIN: Self = Self {
        placement: TenantPlacement::Subdomain,
        host: None,
    };

    pub fn new(
        public_url: &PublicUrl,
        placement: TenantPlacement,
        host: Option<&str>,
    ) -> Result<Self, DirectoryError> {
        let invalid = |msg: &str| Err(DirectoryError::Invalid(msg.into()));
        if !CREATABLE_PLACEMENTS.contains(&placement) {
            return invalid("a tenant can't be created with this placement");
        }
        let host = match (placement.has_custom_host(), host) {
            (true, Some(host)) => {
                public_url
                    .check_custom_host(host)
                    .map_err(|msg| DirectoryError::Invalid(msg.into()))?;
                Some(host.to_owned())
            }
            (true, None) => return invalid("placement custom / custom_realm needs a host"),
            (false, Some(_)) => {
                return invalid("host is only allowed with placement custom or custom_realm");
            }
            (false, None) => None,
        };
        Ok(Self { placement, host })
    }

    pub fn placement(&self) -> TenantPlacement {
        self.placement
    }

    /// The custom host (`tenants.host`), for the custom placements only.
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }
}

/// Whether a stored tenant address (`tenants.placement` + `host`) still
/// holds under today's `PUBLIC_URL`: a custom placement's host must still pass
/// `check_custom_host`. A `PUBLIC_URL` change can put a stored host on the
/// apex or under it, where requests reach another tenant while this one
/// still derives its issuer from that host — two tenants on one issuer.
pub fn host_still_valid(
    public_url: &PublicUrl,
    placement: TenantPlacement,
    host: Option<&str>,
) -> bool {
    !placement.has_custom_host() || host.is_some_and(|h| public_url.check_custom_host(h).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_creatable_placements_parse() {
        for p in CREATABLE_PLACEMENTS {
            assert_eq!(parse_placement(&p.to_value()).unwrap(), p);
        }
        for raw in ["apex", "realm", "", "Subdomain"] {
            assert!(parse_placement(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn a_host_comes_with_a_custom_placement_only() {
        use TenantPlacement as P;
        let u = PublicUrl::parse("https://id.example.com").unwrap();
        let host = Some("login.acme.com");
        for p in [P::Custom, P::CustomRealm] {
            let a = TenantAddress::new(&u, p, host).unwrap();
            assert_eq!((a.placement(), a.host()), (p, host));
            assert!(TenantAddress::new(&u, p, None).is_err(), "{p:?}");
            for bad in ["Login.acme.com", "acme.id.example.com", "id.example.com"] {
                assert!(TenantAddress::new(&u, p, Some(bad)).is_err(), "{bad}");
            }
        }
        for p in [P::Subdomain, P::ApexRealm] {
            assert_eq!(TenantAddress::new(&u, p, None).unwrap().host(), None);
            assert!(TenantAddress::new(&u, p, host).is_err(), "{p:?}");
        }
        assert!(TenantAddress::new(&u, P::Apex, None).is_err());
        assert_eq!(
            TenantAddress::new(&u, P::Subdomain, None).unwrap(),
            TenantAddress::SUBDOMAIN
        );
    }

    #[test]
    fn a_stored_host_is_rechecked_against_public_url() {
        use TenantPlacement as P;
        let old = PublicUrl::parse("https://id.example.com").unwrap();
        let new = PublicUrl::parse("https://acme.com").unwrap();
        for p in [P::Custom, P::CustomRealm] {
            let host = Some("login.acme.com");
            assert!(host_still_valid(&old, p, host), "{p:?}");
            assert!(!host_still_valid(&new, p, host), "{p:?} under the apex");
            assert!(!host_still_valid(&new, p, Some("acme.com")), "{p:?} apex");
            assert!(!host_still_valid(&old, p, None), "{p:?} no host");
        }
        for p in [P::Subdomain, P::Apex, P::ApexRealm] {
            assert!(host_still_valid(&new, p, None), "{p:?}");
        }
    }
}
