//! `tenants.placement`: where a tenant is served.

use sea_orm::entity::prelude::*;

/// Where a tenant is served (`tenants.placement`), fixed at creation. Its
/// address (= issuer) is derived by `Config::tenant_base_url`: the apex is
/// `PUBLIC_URL`'s host, a custom host is `tenants.host`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "Text")]
pub enum TenantPlacement {
    /// `{slug}.{apex}` (every tenant before placements existed).
    #[sea_orm(string_value = "subdomain")]
    Subdomain,
    /// The apex itself (at most one tenant).
    #[sea_orm(string_value = "apex")]
    Apex,
    /// `{apex}/realms/{slug}`.
    #[sea_orm(string_value = "apex_realm")]
    ApexRealm,
    /// The root of `host` (at most one tenant per host).
    #[sea_orm(string_value = "custom")]
    Custom,
    /// `{host}/realms/{slug}`.
    #[sea_orm(string_value = "custom_realm")]
    CustomRealm,
}

impl TenantPlacement {
    /// Whether the tenant lives on `tenants.host` (set iff so).
    pub fn has_custom_host(self) -> bool {
        matches!(self, Self::Custom | Self::CustomRealm)
    }

    /// Whether the tenant lives under `/realms/{slug}` of its host.
    pub fn is_realm(self) -> bool {
        matches!(self, Self::ApexRealm | Self::CustomRealm)
    }

    /// `tenants.apex_slot`: TRUE on the `apex` tenant, whose UNIQUE key
    /// allows one.
    pub fn apex_slot(self) -> Option<bool> {
        (self == Self::Apex).then_some(true)
    }

    /// `tenants.custom_slot`: the host of a `custom` tenant, whose UNIQUE
    /// key allows one root tenant per host.
    pub fn custom_slot(self, host: Option<&str>) -> Option<String> {
        host.filter(|_| self == Self::Custom).map(str::to_owned)
    }
}

#[cfg(test)]
mod tests {
    use super::TenantPlacement as P;

    #[test]
    fn slots_follow_the_placement() {
        assert_eq!(P::Apex.apex_slot(), Some(true));
        for p in [P::Subdomain, P::ApexRealm, P::Custom, P::CustomRealm] {
            assert_eq!(p.apex_slot(), None, "{p:?}");
        }
        let host = Some("id.acme.test");
        assert_eq!(P::Custom.custom_slot(host).as_deref(), host);
        assert_eq!(P::CustomRealm.custom_slot(host), None);
        assert_eq!(P::Custom.custom_slot(None), None);
    }

    #[test]
    fn kinds() {
        assert!(P::Custom.has_custom_host() && P::CustomRealm.has_custom_host());
        assert!(!P::Apex.has_custom_host() && !P::Subdomain.has_custom_host());
        assert!(P::ApexRealm.is_realm() && P::CustomRealm.is_realm());
        assert!(!P::Apex.is_realm() && !P::Custom.is_realm() && !P::Subdomain.is_realm());
    }
}
