//! Runtime configuration, read once from environment variables at startup
//! (parsing in `env.rs`, `PUBLIC_URL` and host matching in `public_url.rs`,
//! custom tenant hosts in `custom_host.rs`).

mod address;
mod custom_host;
mod env;
mod public_url;
mod smtp;
mod telegram;

use std::{fmt, net::SocketAddr, path::PathBuf, str::FromStr};

use anyhow::bail;
use entity::{enums::TenantPlacement, tenants};

pub use address::REALMS_PREFIX;
pub use public_url::{HostKind, PublicUrl};
pub use smtp::SmtpConfig;
pub use telegram::TelegramConfig;

const MASTER_KEY_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

impl FromStr for LogFormat {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            other => bail!("expected `text` or `json`, got `{other}`"),
        }
    }
}

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    /// Externally visible apex origin. Every tenant address follows its
    /// scheme and port; its host is the apex for the placements that have
    /// no custom host (see [`Config::tenant_base_url`]).
    pub public_url: PublicUrl,
    /// AES-256-GCM key wrapping signing keys and TOTP secrets at rest.
    pub master_key: [u8; MASTER_KEY_LEN],
    pub listen_addr: SocketAddr,
    pub metrics_addr: SocketAddr,
    pub log_format: LogFormat,
    pub key_rotation_days: u32,
    pub key_prepublish_hours: u32,
    pub session_ttl_hours: u32,
    pub web_dist_dir: PathBuf,
    /// `false` only for plain-http local development: drops the cookies'
    /// `Secure` attribute and `__Host-` name prefix.
    pub cookie_secure: bool,
    /// Header carrying the client address set by a trusted reverse proxy
    /// (e.g. `X-Forwarded-For`); `None` = use the socket peer address.
    pub trusted_proxy_header: Option<String>,
    /// Outgoing mail; `None` hides every email feature.
    pub smtp: Option<SmtpConfig>,
    /// Telegram bot; `None` hides every Telegram feature.
    pub telegram: Option<TelegramConfig>,
    /// Slug (first host label) of the system tenant (`SYSTEM_TENANT_SLUG`,
    /// default `system`).
    pub system_tenant_slug: String,
    /// `SYSTEM_TENANT_RENAME=1`: startup renames a stored system tenant
    /// whose slug differs from `system_tenant_slug` instead of refusing.
    pub system_tenant_rename: bool,
    /// `APEX_TENANT`: slug of a regular tenant startup adopts as the `apex`
    /// tenant (`directory::adopt_apex_tenant`) when none is stored yet;
    /// ignored after that. Which tenant the apex serves is its stored
    /// placement, not this.
    pub apex_tenant: Option<String>,
    /// Upstream identity providers may use plain `http://` on loopback
    /// hosts. Derived from an `http://` `PUBLIC_URL` (local development);
    /// integration tests set it for their in-process fake provider.
    pub idp_allow_http_loopback: bool,
}

// Hand-written so secrets never reach logs through `{:?}`.
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("database_url", &"<redacted>")
            .field("public_url", &self.public_url.origin())
            .field("master_key", &"<redacted>")
            .field("listen_addr", &self.listen_addr)
            .field("metrics_addr", &self.metrics_addr)
            .field("log_format", &self.log_format)
            .field("key_rotation_days", &self.key_rotation_days)
            .field("key_prepublish_hours", &self.key_prepublish_hours)
            .field("session_ttl_hours", &self.session_ttl_hours)
            .field("web_dist_dir", &self.web_dist_dir)
            .field("cookie_secure", &self.cookie_secure)
            .field("trusted_proxy_header", &self.trusted_proxy_header)
            .field("smtp", &self.smtp)
            .field("telegram", &self.telegram)
            .field("system_tenant_slug", &self.system_tenant_slug)
            .field("system_tenant_rename", &self.system_tenant_rename)
            .field("apex_tenant", &self.apex_tenant)
            .field("idp_allow_http_loopback", &self.idp_allow_http_loopback)
            .finish()
    }
}

impl Config {
    fn validate(&self) -> anyhow::Result<()> {
        if self.listen_addr == self.metrics_addr {
            bail!("LISTEN_ADDR and METRICS_ADDR must differ");
        }
        for (key, value) in [
            ("KEY_ROTATION_DAYS", self.key_rotation_days),
            ("KEY_PREPUBLISH_HOURS", self.key_prepublish_hours),
            ("SESSION_TTL_HOURS", self.session_ttl_hours),
        ] {
            if value == 0 {
                bail!("{key} must be greater than zero");
            }
        }
        // A next key must be published before the current one expires, or
        // relying parties with cached JWKS reject freshly signed tokens.
        if u64::from(self.key_prepublish_hours) >= u64::from(self.key_rotation_days) * 24 {
            bail!("KEY_PREPUBLISH_HOURS must be shorter than KEY_ROTATION_DAYS");
        }
        if !self.cookie_secure && self.public_url.is_https() {
            bail!("COOKIE_SECURE=false is only allowed with an http:// PUBLIC_URL");
        }
        Ok(())
    }

    /// Host of a tenant (no port): where it is served, and its WebAuthn
    /// RP ID. With [`Self::tenant_origin`] and [`Self::tenant_base_url`]
    /// the one derivation of a tenant's address from its placement:
    /// everything deriving a tenant's URL, issuer, CSRF / CORS origin or RP
    /// ID goes through these.
    pub fn tenant_host(&self, tenant: &tenants::Model) -> String {
        self.public_url
            .tenant_host(tenant.placement, tenant.host.as_deref(), &tenant.slug)
    }

    /// Origin of a tenant's host: the only `Origin` its login API accepts,
    /// its own origin for CORS, its WebAuthn origin.
    pub fn tenant_origin(&self, tenant: &tenants::Model) -> String {
        self.public_url.origin_of(&self.tenant_host(tenant))
    }

    /// Base URL of a tenant: its origin, plus `/realms/{slug}` for a realm
    /// placement. Its OIDC issuer and the base of every URL it hands out
    /// (SPA pages, email links, redirect URIs, federation callback).
    pub fn tenant_base_url(&self, tenant: &tenants::Model) -> String {
        self.public_url
            .tenant_base_url(tenant.placement, tenant.host.as_deref(), &tenant.slug)
    }

    /// Path of [`Self::tenant_base_url`] (`/realms/{slug}` or empty).
    pub fn tenant_base_path(&self, tenant: &tenants::Model) -> String {
        PublicUrl::tenant_base_path(tenant.placement, &tenant.slug)
    }

    /// OIDC issuer of a tenant (= its base URL).
    pub fn issuer(&self, tenant: &tenants::Model) -> String {
        self.tenant_base_url(tenant)
    }

    /// WebAuthn RP ID of a tenant (its host, no port).
    pub fn tenant_rp_id(&self, tenant: &tenants::Model) -> String {
        self.tenant_host(tenant)
    }

    /// Base URL of the system tenant, which is always on its subdomain
    /// (`SYSTEM_TENANT_SLUG`): known without loading it.
    pub fn system_tenant_base_url(&self) -> String {
        self.public_url
            .tenant_base_url(TenantPlacement::Subdomain, None, &self.system_tenant_slug)
    }

    /// Whether email can be sent (verification, reset, invites, notices).
    pub fn email_enabled(&self) -> bool {
        self.smtp.is_some()
    }

    /// Whether the Telegram bot is configured (linking, codes, notices).
    pub fn telegram_enabled(&self) -> bool {
        self.telegram.is_some()
    }
}

/// A tenant row placed `placement` (unit tests of the derivation).
#[cfg(test)]
pub(crate) fn test_tenant(
    slug: &str,
    placement: TenantPlacement,
    host: Option<&str>,
) -> tenants::Model {
    let now = chrono::Utc::now().fixed_offset();
    tenants::Model {
        id: uuid::Uuid::now_v7(),
        slug: slug.to_owned(),
        display_name: slug.to_owned(),
        is_system: false,
        disabled: false,
        audit_retention_days: 90,
        mfa_policy: entity::enums::MfaPolicy::Optional,
        logout_revokes_refresh_tokens: true,
        allow_non_expiring_secrets: false,
        system_slot: None,
        placement,
        host: host.map(str::to_owned),
        apex_slot: placement.apex_slot(),
        custom_slot: placement.custom_slot(host),
        created_at: now,
        updated_at: now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(public_url: &str) -> Config {
        let env = std::collections::HashMap::from([
            ("DATABASE_URL", "postgres://x".to_owned()),
            ("PUBLIC_URL", public_url.to_owned()),
            (
                "OAUTH_MASTER_KEY",
                "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=".to_owned(),
            ),
            (
                "COOKIE_SECURE",
                (!public_url.starts_with("http:")).to_string(),
            ),
        ]);
        Config::from_lookup(|k| env.get(k).cloned()).unwrap()
    }

    #[test]
    fn issuer_is_the_base_url_and_origin_rp_id_the_host() {
        use TenantPlacement::*;
        let cfg = config("https://id.example.com:8443");
        for (placement, host, origin, issuer, rp_id) in [
            (
                Subdomain,
                None,
                "https://acme.id.example.com:8443",
                "https://acme.id.example.com:8443",
                "acme.id.example.com",
            ),
            (
                Apex,
                None,
                "https://id.example.com:8443",
                "https://id.example.com:8443",
                "id.example.com",
            ),
            (
                ApexRealm,
                None,
                "https://id.example.com:8443",
                "https://id.example.com:8443/realms/acme",
                "id.example.com",
            ),
            (
                Custom,
                Some("login.acme.test"),
                "https://login.acme.test:8443",
                "https://login.acme.test:8443",
                "login.acme.test",
            ),
            (
                CustomRealm,
                Some("login.acme.test"),
                "https://login.acme.test:8443",
                "https://login.acme.test:8443/realms/acme",
                "login.acme.test",
            ),
        ] {
            let t = test_tenant("acme", placement, host);
            assert_eq!(cfg.tenant_origin(&t), origin, "{placement:?}");
            assert_eq!(cfg.tenant_base_url(&t), issuer, "{placement:?}");
            assert_eq!(cfg.issuer(&t), issuer, "{placement:?}");
            assert_eq!(cfg.tenant_rp_id(&t), rp_id, "{placement:?}");
            assert_eq!(cfg.tenant_host(&t), rp_id, "{placement:?}");
            let path = issuer.strip_prefix(origin).unwrap();
            assert_eq!(cfg.tenant_base_path(&t), path, "{placement:?}");
        }
    }

    #[test]
    fn the_system_tenant_is_on_its_subdomain() {
        assert_eq!(
            config("http://localhost:5173").system_tenant_base_url(),
            "http://system.localhost:5173"
        );
    }
}
