//! `tenants.placement` and `tenants.host`: where a tenant is served (its
//! address and issuer), see `oauth_server::config::Config::tenant_base_url`.
//! Every existing tenant becomes `subdomain`, today's only host-derived
//! placement; startup adopts a set `APEX_TENANT` as the `apex` tenant.
//!
//! The "at most one" rules are slot columns under UNIQUE keys (NULLs are
//! distinct on every backend): `apex_slot` is TRUE on the `apex` tenant,
//! `custom_slot` is the host of a `custom` tenant (one root tenant per
//! host). Tying a slot to `placement`, and `host` to the `custom*`
//! placements, needs a CHECK over two columns, and none can be added to an
//! existing table portably (SQLite only takes column constraints in
//! `ADD COLUMN`, MySQL refuses a column constraint naming another column).
//! So the application sets them together (`TenantPlacement::apex_slot` /
//! `custom_slot`, written wherever `placement` is) and each column's own
//! domain is checked here.

use sea_orm_migration::prelude::*;

use crate::cols::*;

pub struct Migration;

pub const NAME: &str = "m20261207_000003_tenant_placement";

impl MigrationName for Migration {
    fn name(&self) -> &str {
        NAME
    }
}

const TABLE: &str = "tenants";

/// A DNS name (RFC 1035).
const HOST_LEN: u32 = 253;

/// `entity::enums::TenantPlacement`.
pub const PLACEMENTS: [&str; 5] = ["subdomain", "apex", "apex_realm", "custom", "custom_realm"];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // One column per statement: SQLite alters one thing at a time.
        for column in [
            string_default("placement", 16, "subdomain")
                .check(check(
                    "tenants_placement_check",
                    one_of("placement", &PLACEMENTS),
                ))
                .to_owned(),
            string_null("host", HOST_LEN)
                .check(length_check("tenants_host_check", "host", 1, HOST_LEN))
                .to_owned(),
            ColumnDef::new("apex_slot")
                .boolean()
                .null()
                .check(check(
                    "tenants_apex_slot_check",
                    Expr::col("apex_slot").eq(true),
                ))
                .to_owned(),
            string_null("custom_slot", HOST_LEN)
                .check(length_check(
                    "tenants_custom_slot_check",
                    "custom_slot",
                    1,
                    HOST_LEN,
                ))
                .to_owned(),
        ] {
            manager
                .alter_table(Table::alter().table(TABLE).add_column(column).to_owned())
                .await?;
        }
        for (name, col) in [
            ("tenants_single_apex", "apex_slot"),
            ("tenants_custom_slot_key", "custom_slot"),
        ] {
            manager
                .create_index(
                    Index::create()
                        .name(name)
                        .table(TABLE)
                        .col(col)
                        .unique()
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for name in ["tenants_custom_slot_key", "tenants_single_apex"] {
            manager
                .drop_index(Index::drop().name(name).table(TABLE).to_owned())
                .await?;
        }
        for col in ["custom_slot", "apex_slot", "host", "placement"] {
            manager
                .alter_table(Table::alter().table(TABLE).drop_column(col).to_owned())
                .await?;
        }
        Ok(())
    }
}
