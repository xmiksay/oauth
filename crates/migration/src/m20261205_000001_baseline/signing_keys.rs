//! Per-tenant token signing keys (private half AES-256-GCM wrapped).

use sea_orm_migration::prelude::*;

use crate::cols::*;

pub async fn up(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    create(
        manager,
        vec![signing_keys()],
        vec![index(
            "signing_keys_tenant_status",
            "signing_keys",
            &["tenant_id", "status"],
        )],
    )
    .await
}

// At most one `active` and one `next` key per (tenant, alg): `slot` repeats
// the status of those two and is NULL on retired keys, and the UNIQUE key
// over it ignores NULLs (a partial unique index would be Postgres-only).
// The key is checked per statement, so rotation retires the old active key
// before promoting the next one.
fn signing_keys() -> TableCreateStatement {
    Table::create()
        .table("signing_keys")
        .col(id())
        .col(uuid("tenant_id"))
        .col(string("kid", 64))
        .col(string("alg", 8))
        .col(string("status", 8))
        .col(blob("private_key_enc"))
        .col(json("public_jwk"))
        .col(timestamp_now("created_at"))
        .col(timestamp_null("activated_at"))
        .col(timestamp_null("retired_at"))
        // A retired key stays in JWKS until this instant.
        .col(timestamp_null("expires_at"))
        .col(string_null("slot", 8))
        .index(&mut unique("signing_keys_kid_key", &["kid"]))
        .index(&mut unique(
            "signing_keys_one_per_slot",
            &["tenant_id", "alg", "slot"],
        ))
        .foreign_key(&mut tenant_fk(
            "signing_keys",
            "signing_keys_tenant_id_fkey",
        ))
        .check(check(
            "signing_keys_alg_check",
            one_of("alg", &["RS256", "ES256"]),
        ))
        .check(check(
            "signing_keys_status_check",
            one_of("status", &["next", "active", "retired"]),
        ))
        .check(check(
            "signing_keys_check",
            Condition::any()
                .add(Expr::col("status").ne("active"))
                .add(Expr::col("activated_at").is_not_null()),
        ))
        .check(check(
            "signing_keys_check1",
            Condition::any().add(Expr::col("status").ne("retired")).add(
                Condition::all()
                    .add(Expr::col("retired_at").is_not_null())
                    .add(Expr::col("expires_at").is_not_null()),
            ),
        ))
        .check(check(
            "signing_keys_slot_check",
            Condition::any()
                .add(
                    Condition::all()
                        .add(Expr::col("status").eq("retired"))
                        .add(Expr::col("slot").is_null()),
                )
                .add(
                    Condition::all()
                        .add(Expr::col("status").ne("retired"))
                        .add(Expr::col("slot").is_not_null())
                        .add(Expr::col("slot").eq(Expr::col("status"))),
                ),
        ))
        .to_owned()
}
