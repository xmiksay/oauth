//! A tenant's address from its placement (`tenants.placement` + `host`):
//! the one derivation behind `Config::tenant_host` / `tenant_origin` /
//! `tenant_base_url`. Scheme and port always follow `PUBLIC_URL`.

use entity::enums::TenantPlacement;

use super::PublicUrl;

/// Path prefix of realm tenants (`{host}/realms/{slug}`).
pub const REALMS_PREFIX: &str = "/realms/";

impl PublicUrl {
    /// `scheme://{host}[:port]`: the origin of `host` under the apex's
    /// scheme and port (every tenant address shares them).
    pub fn origin_of(&self, host: &str) -> String {
        format!("{}://{host}{}", self.scheme(), self.port_suffix())
    }

    /// Host (no port) of a tenant placed `placement`: `{slug}.{apex}`, the
    /// apex, or its custom `host`. A custom placement without a host (the
    /// application never writes one) falls back to the subdomain, which
    /// `tenancy` never serves it on.
    pub fn tenant_host(
        &self,
        placement: TenantPlacement,
        custom_host: Option<&str>,
        slug: &str,
    ) -> String {
        let subdomain = || format!("{slug}.{}", self.host());
        match placement {
            TenantPlacement::Subdomain => subdomain(),
            TenantPlacement::Apex | TenantPlacement::ApexRealm => self.host().to_owned(),
            TenantPlacement::Custom | TenantPlacement::CustomRealm => {
                custom_host.map_or_else(subdomain, str::to_owned)
            }
        }
    }

    /// Base URL (= OIDC issuer) of a tenant: the origin of its
    /// [`Self::tenant_host`], plus `/realms/{slug}` for a realm placement.
    pub fn tenant_base_url(
        &self,
        placement: TenantPlacement,
        custom_host: Option<&str>,
        slug: &str,
    ) -> String {
        let origin = self.origin_of(&self.tenant_host(placement, custom_host, slug));
        format!("{origin}{}", Self::tenant_base_path(placement, slug))
    }

    /// Path of a tenant's [`Self::tenant_base_url`]: `/realms/{slug}` for a
    /// realm placement, empty otherwise. Its routes are served under it.
    pub fn tenant_base_path(placement: TenantPlacement, slug: &str) -> String {
        if placement.is_realm() {
            format!("{REALMS_PREFIX}{slug}")
        } else {
            String::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `(placement, custom host)` → expected `(host, base URL)` for tenant
    /// `acme`, `{o}` standing for the origin's `scheme://` and `{p}` for its
    /// port suffix.
    const PLACEMENTS: [(TenantPlacement, Option<&str>, &str, &str); 5] = [
        (
            TenantPlacement::Subdomain,
            None,
            "acme.{apex}",
            "{o}acme.{apex}{p}",
        ),
        (TenantPlacement::Apex, None, "{apex}", "{o}{apex}{p}"),
        (
            TenantPlacement::ApexRealm,
            None,
            "{apex}",
            "{o}{apex}{p}/realms/acme",
        ),
        (
            TenantPlacement::Custom,
            Some("login.acme.test"),
            "login.acme.test",
            "{o}login.acme.test{p}",
        ),
        (
            TenantPlacement::CustomRealm,
            Some("login.acme.test"),
            "login.acme.test",
            "{o}login.acme.test{p}/realms/acme",
        ),
    ];

    #[test]
    fn tenant_addresses_per_placement() {
        for (raw, o, apex, p) in [
            ("https://id.example.com", "https://", "id.example.com", ""),
            ("http://id.example.com", "http://", "id.example.com", ""),
            (
                "https://id.example.com:8443",
                "https://",
                "id.example.com",
                ":8443",
            ),
            ("http://localhost:5173", "http://", "localhost", ":5173"),
        ] {
            let u = PublicUrl::parse(raw).unwrap();
            let fill = |s: &str| {
                s.replace("{o}", o)
                    .replace("{apex}", apex)
                    .replace("{p}", p)
            };
            for (placement, custom, host, base) in PLACEMENTS {
                let (host, base) = (fill(host), fill(base));
                assert_eq!(
                    u.tenant_host(placement, custom, "acme"),
                    host,
                    "{raw} {placement:?}"
                );
                assert_eq!(
                    u.tenant_base_url(placement, custom, "acme"),
                    base,
                    "{raw} {placement:?}"
                );
                let path = PublicUrl::tenant_base_path(placement, "acme");
                assert_eq!(
                    base,
                    format!("{}{path}", u.origin_of(&host)),
                    "{raw} {placement:?}"
                );
            }
        }
    }

    #[test]
    fn a_host_only_counts_for_custom_placements() {
        let u = PublicUrl::parse("https://id.example.com").unwrap();
        let stray = Some("evil.test");
        assert_eq!(
            u.tenant_base_url(TenantPlacement::Subdomain, stray, "acme"),
            "https://acme.id.example.com"
        );
        assert_eq!(
            u.tenant_base_url(TenantPlacement::ApexRealm, stray, "acme"),
            "https://id.example.com/realms/acme"
        );
        // A custom tenant without its host never gets the apex.
        assert_eq!(
            u.tenant_host(TenantPlacement::Custom, None, "acme"),
            "acme.id.example.com"
        );
    }
}
