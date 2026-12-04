//! A list of strings stored as a JSON array (scopes, `amr`, redirect URIs,
//! …): portable where a Postgres `text[]` is not. Order is kept.

use std::ops::{Deref, DerefMut};

use sea_orm::FromJsonQueryResult;
use serde::{Deserialize, Serialize};

#[derive(
    Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, FromJsonQueryResult,
)]
#[serde(transparent)]
pub struct StringList(pub Vec<String>);

impl StringList {
    pub fn into_vec(self) -> Vec<String> {
        self.0
    }
}

impl Deref for StringList {
    type Target = Vec<String>;

    fn deref(&self) -> &Vec<String> {
        &self.0
    }
}

impl DerefMut for StringList {
    fn deref_mut(&mut self) -> &mut Vec<String> {
        &mut self.0
    }
}

// Comparisons with plain lists (`list == ["openid"]`), like `Vec` has.
impl<A, const N: usize> PartialEq<[A; N]> for StringList
where
    String: PartialEq<A>,
{
    fn eq(&self, other: &[A; N]) -> bool {
        self.0 == other
    }
}

impl<A> PartialEq<&[A]> for StringList
where
    String: PartialEq<A>,
{
    fn eq(&self, other: &&[A]) -> bool {
        self.0 == *other
    }
}

impl<A> PartialEq<Vec<A>> for StringList
where
    String: PartialEq<A>,
{
    fn eq(&self, other: &Vec<A>) -> bool {
        self.0 == *other
    }
}

impl From<Vec<String>> for StringList {
    fn from(list: Vec<String>) -> Self {
        Self(list)
    }
}

impl From<&[String]> for StringList {
    fn from(list: &[String]) -> Self {
        Self(list.to_vec())
    }
}

impl From<StringList> for Vec<String> {
    fn from(list: StringList) -> Self {
        list.0
    }
}

impl FromIterator<String> for StringList {
    fn from_iter<I: IntoIterator<Item = String>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl IntoIterator for StringList {
    type Item = String;
    type IntoIter = std::vec::IntoIter<String>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a StringList {
    type Item = &'a String;
    type IntoIter = std::slice::Iter<'a, String>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_as_a_plain_json_array_in_order() {
        let list = StringList(vec!["openid".into(), "email".into(), "a\"b".into()]);
        let json = serde_json::to_string(&list).unwrap();
        assert_eq!(json, r#"["openid","email","a\"b"]"#);
        assert_eq!(serde_json::from_str::<StringList>(&json).unwrap(), list);
        assert_eq!(serde_json::to_string(&StringList::default()).unwrap(), "[]");
    }
}
