//! The HPACK choices a fingerprint can see: what gets indexed, what never does, and when
//! strings are Huffman coded.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::hpack::huffman_len;

/// How the encoder represents each header field.
///
/// A field already in the static or dynamic table, name and value, always goes out as an
/// index unless its rule says [`Indexing::NeverIndexed`]; Chromium, Firefox and nghttp2 all do
/// this. Otherwise the field is a literal, referencing a table name where one exists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HpackPolicy {
    /// Upper bound on the encoder's dynamic table. `None` follows the peer's
    /// `SETTINGS_HEADER_TABLE_SIZE`, which starts at 4,096. Any change from 4,096 is announced
    /// with a size update at the start of the next field block.
    pub max_table_size: Option<u32>,
    /// The representation for fields no rule matches.
    pub default_indexing: Indexing,
    /// Overrides by field name; the first rule that matches wins.
    #[serde(default)]
    pub rules: Vec<IndexingRule>,
    /// When string literals are Huffman coded.
    pub huffman: Huffman,
    /// Split `cookie` into one field per crumb, as RFC 9113 section 8.2.3 allows and Chromium
    /// does: leading and trailing spaces and tabs trimmed, split at each `;`, one space after
    /// it dropped.
    #[serde(default)]
    pub split_cookies: bool,
}

impl HpackPolicy {
    /// The representation for one field.
    #[must_use]
    pub fn indexing(&self, name: &[u8], value: &[u8]) -> Indexing {
        self.rules
            .iter()
            .find(|rule| rule.matches(name, value))
            .map_or(self.default_indexing, |rule| rule.indexing)
    }

    /// Whether `raw` goes out Huffman coded.
    #[must_use]
    pub fn use_huffman(&self, raw: &[u8]) -> bool {
        match self.huffman {
            Huffman::Always => true,
            Huffman::Never => false,
            Huffman::WhenShorter => huffman_len(raw) < raw.len(),
        }
    }
}

/// An HPACK literal representation (RFC 7541 section 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Indexing {
    /// Literal with incremental indexing: the field enters the dynamic table.
    Incremental,
    /// Literal without indexing.
    WithoutIndexing,
    /// Literal never indexed: no intermediary may index it either.
    NeverIndexed,
}

/// A per-field override of [`HpackPolicy::default_indexing`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexingRule {
    /// The field name the rule applies to, pseudo-headers included.
    pub name: FieldName,
    /// When set, the rule only matches values shorter than this many bytes.
    #[serde(default)]
    pub shorter_than: Option<usize>,
    /// The representation.
    pub indexing: Indexing,
}

impl IndexingRule {
    fn matches(&self, name: &[u8], value: &[u8]) -> bool {
        self.name.0.as_bytes() == name && self.shorter_than.is_none_or(|limit| value.len() < limit)
    }
}

/// When the encoder Huffman codes a string literal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Huffman {
    /// Every string.
    Always,
    /// No string.
    Never,
    /// Only when the coded form is strictly shorter, as Chromium and nghttp2 decide.
    WhenShorter,
}

/// A field name as HTTP/2 carries it: not empty, no uppercase, no whitespace or controls.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FieldName(String);

impl FieldName {
    /// `Some` when `name` is a valid HTTP/2 field name.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Option<Self> {
        let name = name.into();
        let valid = !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && !byte.is_ascii_uppercase());
        valid.then_some(Self(name))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A field name with uppercase letters, whitespace or controls, or none at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidFieldName;

impl fmt::Display for InvalidFieldName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("field names must be non-empty lowercase visible ASCII")
    }
}

impl TryFrom<String> for FieldName {
    type Error = InvalidFieldName;

    fn try_from(name: String) -> Result<Self, InvalidFieldName> {
        Self::new(name).ok_or(InvalidFieldName)
    }
}

impl From<FieldName> for String {
    fn from(name: FieldName) -> Self {
        name.0
    }
}
