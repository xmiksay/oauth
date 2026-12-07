use std::path::PathBuf;

use clap::{ArgGroup, Parser, Subcommand};
use entity::enums::TenantPlacement;
use oauth_server::{
    bootstrap::{self, TenantOptions, provisioning},
    build_info,
    config::Config,
    db, directory, provision,
    serve::{self, LogTarget},
    telegram,
};

#[derive(Parser)]
#[command(
    name = "oauth",
    version = build_info::LONG_VERSION,
    about = "Entra-like multi-tenant OAuth 2.1 / OIDC provider"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the HTTP server (migrates the database on startup).
    Serve,
    /// Create a tenant (the system tenant, SYSTEM_TENANT_SLUG, unless
    /// --tenant), its first Global Admin
    /// and / or a provisioning app (idempotent; migrates first). Prints a
    /// one-time password / client secret when one is issued; with
    /// `--output json` stdout carries one JSON object and logs go to stderr.
    #[command(group(ArgGroup::new("what").required(true).multiple(true)
        .args(["admin_email", "provisioning_app"])))]
    Bootstrap {
        /// Email of a Global Admin of the tenant.
        #[arg(long)]
        admin_email: Option<String>,
        /// Display name for a newly created admin.
        #[arg(long)]
        display_name: Option<String>,
        /// Issue a new one-time password if the admin already exists.
        #[arg(long)]
        reset_password: bool,
        /// Bootstrap this regular tenant (created when missing) instead of
        /// the system tenant.
        #[arg(long)]
        tenant: Option<String>,
        /// Display name of a newly created --tenant (default: its slug).
        #[arg(long, requires = "tenant")]
        tenant_name: Option<String>,
        /// Placement of a newly created --tenant: `subdomain` (default,
        /// `{slug}.{apex}`), `apex_realm` (`{apex}/realms/{slug}`), `custom`
        /// (the root of --tenant-host) or `custom_realm`
        /// (`{tenant-host}/realms/{slug}`).
        #[arg(long, requires = "tenant", value_parser = parse_placement)]
        tenant_placement: Option<TenantPlacement>,
        /// Custom host (DNS name, no port) of a newly created `custom` /
        /// `custom_realm` --tenant.
        #[arg(long, requires = "tenant_placement")]
        tenant_host: Option<String>,
        /// client_id of a confidential app holding a management API role
        /// (client credentials); its secret is printed when it is created.
        #[arg(long)]
        provisioning_app: Option<String>,
        /// The management API role of the provisioning app.
        #[arg(long, value_enum, default_value_t = provisioning::Role::ReadWrite, requires = "provisioning_app")]
        provisioning_role: provisioning::Role,
        /// Issue a new secret for an existing provisioning app.
        #[arg(long, requires = "provisioning_app")]
        rotate_secret: bool,
        /// Allow a takeover of an existing app: making one that holds no
        /// provisioning role the provisioning app, upgrading one holding
        /// Directory.Read.All to read-write, or (for an app bootstrap did
        /// not make) downgrading it or issuing it a secret.
        #[arg(long, requires = "provisioning_app")]
        adopt_app: bool,
        /// `json`: print exactly one JSON object on stdout (logs on stderr);
        /// nothing on stdout when bootstrap fails.
        #[arg(long, value_enum, default_value_t = bootstrap::Output::Text)]
        output: bootstrap::Output,
    },
    /// Apply a declarative tenant file (YAML) in one transaction: create /
    /// update what it declares, delete managed objects it no longer does.
    Apply {
        /// The tenant file.
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Print the changes without writing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Telegram bot administration.
    Telegram {
        #[command(subcommand)]
        command: TelegramCommand,
    },
}

#[derive(Subcommand)]
enum TelegramCommand {
    /// Register `{PUBLIC_URL}/telegram/webhook` (with the webhook secret)
    /// as the bot's webhook.
    SetWebhook,
}

/// `--tenant-placement`: the placements a tenant can be created with.
fn parse_placement(raw: &str) -> Result<TenantPlacement, String> {
    directory::parse_placement(raw).map_err(|err| err.to_string())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve => {
            let config = Config::from_env()?;
            serve::init_tracing(config.log_format)?;
            serve::run(config).await
        }
        Command::Bootstrap {
            admin_email,
            display_name,
            reset_password,
            tenant,
            tenant_name,
            tenant_placement,
            tenant_host,
            provisioning_app,
            provisioning_role,
            rotate_secret,
            adopt_app,
            output,
        } => {
            let config = Config::from_env()?;
            let logs = match output {
                bootstrap::Output::Text => LogTarget::Stdout,
                bootstrap::Output::Json => LogTarget::Stderr,
            };
            serve::init_tracing_to(config.log_format, logs)?;
            let db = db::connect(&config.database_url).await?;
            let opts = bootstrap::Options {
                admin_email,
                display_name,
                reset_password,
                tenant: tenant.map(|slug| TenantOptions {
                    slug,
                    display_name: tenant_name,
                    placement: tenant_placement,
                    host: tenant_host,
                }),
                provisioning: provisioning_app.map(|client_id| provisioning::Options {
                    client_id,
                    role: provisioning_role,
                    rotate_secret,
                    adopt: adopt_app,
                }),
            };
            let report = bootstrap::run(&db, &config, &opts).await?;
            let text = match output {
                bootstrap::Output::Text => report.render(),
                bootstrap::Output::Json => report.render_json()?,
            };
            println!("{text}");
            Ok(())
        }
        Command::Apply { file, dry_run } => {
            let config = Config::from_env()?;
            serve::init_tracing(config.log_format)?;
            let text = provision::spec::read_file(&file)?;
            let spec = provision::parse(&text)?;
            let db = db::connect(&config.database_url).await?;
            // `Spec::check` already refused other names; this keeps the
            // server's own secrets out of reach should a path skip it.
            let env = |name: &str| {
                name.starts_with(provision::spec::ENV_PREFIX)
                    .then(|| std::env::var(name).ok())
                    .flatten()
            };
            let opts = provision::Options { dry_run };
            let report = provision::run(&db, &config, &spec, &opts, &env).await?;
            println!("{}", report.render());
            Ok(())
        }
        Command::Telegram {
            command: TelegramCommand::SetWebhook,
        } => {
            let config = Config::from_env()?;
            serve::init_tracing(config.log_format)?;
            let url = telegram::set_webhook(&config).await?;
            println!("Telegram webhook registered: {url}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_is_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn version_names_the_commit() {
        use clap::CommandFactory;
        assert_eq!(
            Cli::command().render_version(),
            format!("oauth {} ({})\n", build_info::VERSION, build_info::COMMIT)
        );
    }

    #[test]
    fn bootstrap_needs_an_admin_or_a_provisioning_app() {
        assert!(Cli::try_parse_from(["oauth", "bootstrap"]).is_err());
        assert!(Cli::try_parse_from(["oauth", "bootstrap", "--tenant", "acme"]).is_err());
        assert!(
            Cli::try_parse_from([
                "oauth",
                "bootstrap",
                "--rotate-secret",
                "--admin-email",
                "a@b.c"
            ])
            .is_err()
        );
        let ok = Cli::try_parse_from([
            "oauth",
            "bootstrap",
            "--tenant",
            "acme",
            "--provisioning-app",
            "ci",
            "--provisioning-role",
            "read",
        ]);
        assert!(ok.is_ok());
        assert!(Cli::try_parse_from(["oauth", "apply", "-f", "t.yaml", "--dry-run"]).is_ok());
        let placed = ["oauth", "bootstrap", "--admin-email", "a@b.c"];
        let realm = ["--tenant", "acme", "--tenant-placement", "apex_realm"];
        assert!(Cli::try_parse_from(placed.iter().chain(&realm)).is_ok());
        let apex = ["--tenant", "acme", "--tenant-placement", "apex"];
        assert!(Cli::try_parse_from(placed.iter().chain(&apex)).is_err());
        // Only for a --tenant (the system tenant is always on its subdomain).
        let alone = ["--tenant-placement", "subdomain"];
        assert!(Cli::try_parse_from(placed.iter().chain(&alone)).is_err());
        let custom = [
            "--tenant",
            "acme",
            "--tenant-placement",
            "custom",
            "--tenant-host",
            "login.acme.test",
        ];
        assert!(Cli::try_parse_from(placed.iter().chain(&custom)).is_ok());
        // A host comes with its placement.
        let hostless = ["--tenant", "acme", "--tenant-host", "login.acme.test"];
        assert!(Cli::try_parse_from(placed.iter().chain(&hostless)).is_err());
        let json = ["oauth", "bootstrap", "--admin-email", "a@b.c", "--output"];
        assert!(Cli::try_parse_from(json.iter().chain(&["json"])).is_ok());
        assert!(Cli::try_parse_from(json.iter().chain(&["yaml"])).is_err());
    }
}
