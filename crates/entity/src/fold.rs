//! Case folding for the stored normalized key columns (`users.email_key`,
//! `groups.display_name_key`). Their plain UNIQUE keys give case-insensitive
//! uniqueness on every backend, without relying on a database's `lower()`
//! (SQLite's folds only ASCII, ICU's is context-sensitive). Both entities
//! fill the key in `before_save`, and lookups compare against `key` of the
//! input — so this is the one definition.

/// Unicode *simple* lowercase mapping, character by character: what 0.3.0
/// stored through Postgres `lower()` on a UTF-8 libc or builtin locale, so
/// converted keys and new ones agree. (Rust's `str::to_lowercase` is the
/// full mapping: a final `Σ` becomes `ς` and `İ` two characters.) Callers
/// trim first where the stored value is trimmed.
pub fn key(value: &str) -> String {
    value.chars().map(simple_lowercase).collect()
}

fn simple_lowercase(c: char) -> char {
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(l), None) => l,
        // Only U+0130 has a multi-character (full) lowercase; its simple
        // mapping is a plain `i`.
        _ if c == '\u{130}' => 'i',
        _ => c,
    }
}

#[cfg(test)]
mod tests {
    use super::key;

    #[test]
    fn folds_ascii_and_unicode_case() {
        assert_eq!(key("Alice@Example.COM"), "alice@example.com");
        assert_eq!(key("Účetní ODDĚLENÍ"), "účetní oddělení");
        assert_eq!(key("ops"), key("OPS"));
        assert_ne!(key("ops"), key("ops "));
    }

    #[test]
    fn uses_the_simple_context_free_mapping() {
        // Every sigma folds alike (no final `ς`), and `İ` stays one char.
        assert_eq!(key("ΟΜΑΣ"), "ομασ");
        assert_eq!(key("İSTANBUL"), "istanbul");
        assert_eq!(key("ß"), "ß");
    }
}
