//! Classifying constraint violations on every backend. The kind comes from
//! sqlx's [`ErrorKind`] (SQLSTATE on Postgres, the error number on MySQL,
//! the extended result code on SQLite); which unique key was hit needs the
//! constraint name, which only Postgres reports as such. MySQL names it at
//! the end of its message (`Duplicate entry '…' for key
//! 'users.users_tenant_email'`), SQLite lists the key's columns instead
//! (`UNIQUE constraint failed: users.tenant_id, users.email_key`), so a
//! [`UniqueKey`] carries both.

use sea_orm::{
    DbErr, RuntimeErr,
    sqlx::{self, error::ErrorKind},
};

/// A unique constraint the application maps to a user-facing error. Must
/// match its migration (name, table, columns in order).
#[derive(Debug)]
pub struct UniqueKey {
    pub name: &'static str,
    pub table: &'static str,
    pub columns: &'static [&'static str],
}

pub const USERS_TENANT_EMAIL: UniqueKey = UniqueKey {
    name: "users_tenant_email",
    table: "users",
    columns: &["tenant_id", "email_key"],
};
pub const TENANTS_SLUG: UniqueKey = UniqueKey {
    name: "tenants_slug_key",
    table: "tenants",
    columns: &["slug"],
};
/// One `custom` (root) tenant per host (`tenants.custom_slot`).
pub const TENANTS_CUSTOM_SLOT: UniqueKey = UniqueKey {
    name: "tenants_custom_slot_key",
    table: "tenants",
    columns: &["custom_slot"],
};
pub const APPLICATIONS_CLIENT_ID: UniqueKey = UniqueKey {
    name: "applications_tenant_id_client_id_key",
    table: "applications",
    columns: &["tenant_id", "client_id"],
};
pub const APPLICATIONS_IDENTIFIER_URI: UniqueKey = UniqueKey {
    name: "applications_tenant_id_identifier_uri_key",
    table: "applications",
    columns: &["tenant_id", "identifier_uri"],
};

/// The database's error behind `err`, if the statement reached it.
fn database_error(err: &DbErr) -> Option<&dyn sqlx::error::DatabaseError> {
    match err {
        DbErr::Exec(RuntimeErr::SqlxError(e)) | DbErr::Query(RuntimeErr::SqlxError(e)) => {
            match e.as_ref() {
                sqlx::Error::Database(db) => Some(db.as_ref()),
                _ => None,
            }
        }
        _ => None,
    }
}

/// True if `err` violated the unique key `key`.
pub fn violates_unique(err: &DbErr, key: &UniqueKey) -> bool {
    database_error(err).is_some_and(|e| {
        e.kind() == ErrorKind::UniqueViolation
            && match e.constraint() {
                Some(name) => name == key.name,
                None => mysql_names(e.message(), key) || sqlite_names(e.message(), key),
            }
    })
}

/// True if `err` violated any unique key (or primary key).
pub fn violates_any_unique(err: &DbErr) -> bool {
    database_error(err).is_some_and(|e| e.kind() == ErrorKind::UniqueViolation)
}

pub fn violates_foreign_key(err: &DbErr) -> bool {
    database_error(err).is_some_and(|e| e.kind() == ErrorKind::ForeignKeyViolation)
}

/// Whether MySQL's duplicate-key `message` names `key` (`table.name`). The
/// duplicated value is quoted verbatim before it and may contain anything,
/// so the key name is read from the end.
fn mysql_names(message: &str, key: &UniqueKey) -> bool {
    message
        .strip_suffix('\'')
        .and_then(|m| m.rsplit_once(" for key '"))
        .is_some_and(|(head, named)| {
            head.starts_with("Duplicate entry '") && named == format!("{}.{}", key.table, key.name)
        })
}

/// Whether SQLite's unique violation `message` names exactly `key`'s columns.
fn sqlite_names(message: &str, key: &UniqueKey) -> bool {
    let Some(columns) = message.strip_prefix("UNIQUE constraint failed: ") else {
        return false;
    };
    let mut named = columns.split(", ");
    let all_match = key
        .columns
        .iter()
        .all(|col| named.next() == Some(&format!("{}.{col}", key.table)));
    all_match && named.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mysql_messages_name_the_key_last() {
        let msg = "Duplicate entry '\\x01-ann@example.com' for key 'users.users_tenant_email'";
        assert!(mysql_names(msg, &USERS_TENANT_EMAIL));
        assert!(!mysql_names(msg, &TENANTS_SLUG));
        assert!(mysql_names(
            "Duplicate entry 'contoso' for key 'tenants.tenants_slug_key'",
            &TENANTS_SLUG
        ));
    }

    #[test]
    fn mysql_messages_cannot_be_spoofed_by_the_value() {
        // A value that itself reads like the key's name must not count.
        let msg = "Duplicate entry 'x' for key 'tenants.tenants_slug_key' \
                   for key 'tenants.PRIMARY'";
        assert!(!mysql_names(msg, &TENANTS_SLUG));
        for msg in [
            "Duplicate entry 'a' for key 'tenants_slug_key'",
            "Duplicate entry 'a' for key 'users.tenants_slug_key'",
            "Cannot add 'a' for key 'tenants.tenants_slug_key'",
        ] {
            assert!(!mysql_names(msg, &TENANTS_SLUG), "{msg}");
        }
    }

    #[test]
    fn sqlite_messages_name_the_key_by_its_columns() {
        let msg = "UNIQUE constraint failed: users.tenant_id, users.email_key";
        assert!(sqlite_names(msg, &USERS_TENANT_EMAIL));
        assert!(!sqlite_names(msg, &TENANTS_SLUG));
        assert!(sqlite_names(
            "UNIQUE constraint failed: tenants.slug",
            &TENANTS_SLUG
        ));
    }

    #[test]
    fn sqlite_messages_must_match_every_column() {
        for msg in [
            "UNIQUE constraint failed: users.tenant_id",
            "UNIQUE constraint failed: users.tenant_id, users.email_key, users.id",
            "UNIQUE constraint failed: groups.tenant_id, groups.email_key",
            "NOT NULL constraint failed: users.tenant_id, users.email_key",
        ] {
            assert!(!sqlite_names(msg, &USERS_TENANT_EMAIL), "{msg}");
        }
        assert!(!sqlite_names(
            "UNIQUE constraint failed: applications.tenant_id, applications.client_id",
            &APPLICATIONS_IDENTIFIER_URI
        ));
    }
}
