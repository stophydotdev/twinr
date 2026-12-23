use serde::{Deserialize, Serialize};

use super::FieldName;
use crate::h2::hpack::huffman_len;

/// How the encoder represents each header field.
///
/// A field already in the static or dynamic table, name and value, always goes out as an
/// index unless its rule says [`Indexing::NeverIndexed`], as Chromium, Firefox and nghttp2 do.
/// Otherwise the field is a literal, referencing a table name where one exists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HpackPolicy {
    /// Upper bound on the encoder's dynamic table. `None` follows the peer's
    /// `SETTINGS_HEADER_TABLE_SIZE`. Any change from 4,096 is announced with a size update at
    /// the start of the next field block.
    pub max_table_size: Option<u32>,
    /// The representation for fields no rule matches.
    pub default_indexing: Indexing,
    /// Overrides by field name; the first rule that matches wins.
    #[serde(default)]
    pub rules: Vec<IndexingRule>,
    /// When string literals are Huffman coded.
    pub huffman: Huffman,
    /// Split `cookie` into one field per crumb, as RFC 9113 section 8.2.3 allows and Chromium
    /// does: outer spaces and tabs trimmed, split at each `;`, one space after it dropped.
    #[serde(default)]
    pub split_cookies: bool,
    /// Which entry a literal names when several hold its name.
    #[serde(default, skip_serializing_if = "is_default")]
    pub name_reference: NameReference,
    /// Which fields a rule asking for a literal applies to.
    #[serde(default, skip_serializing_if = "is_default")]
    pub rule_scope: RuleScope,
    /// The largest field the encoder enters into the dynamic table.
    #[serde(default, skip_serializing_if = "is_default")]
    pub index_limit: IndexLimit,
}

/// Which fields an [`IndexingRule`] asking for a literal applies to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleScope {
    /// Fields no table holds whole; a whole match goes out as an index unless the rule says
    /// [`Indexing::NeverIndexed`], as Chromium and nghttp2 do.
    #[default]
    Unmatched,
    /// Every field, as Firefox sends `:path /` as a literal.
    All,
}

/// Which fields the encoder enters into the dynamic table when its policy says to index them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexLimit {
    /// Every field; one larger than the table empties it and stays out, as RFC 7541 has it.
    #[default]
    Table,
    /// A field of at most half the table, and none while the table holds under 128 bytes, as
    /// Firefox decides; the others go out without indexing.
    HalfTable,
}

/// Which table entry a literal field names when more than one holds its name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameReference {
    /// The lowest index: the first static entry, else the newest dynamic one, as Chromium and
    /// nghttp2 pick.
    #[default]
    First,
    /// The highest index: the oldest dynamic entry, else the last static one, as Firefox picks.
    Last,
}

impl HpackPolicy {
    /// The representation the policy picks for a field that is not in a table whole.
    #[must_use]
    pub fn indexing(&self, name: &[u8], value: &[u8]) -> Indexing {
        self.rule(name, value)
            .map_or(self.default_indexing, |rule| rule.indexing)
    }

    /// The first rule that matches the field, if any.
    #[must_use]
    pub fn rule(&self, name: &[u8], value: &[u8]) -> Option<&IndexingRule> {
        let matches = |rule: &&IndexingRule| {
            rule.name.as_str().as_bytes() == name
                && rule.shorter_than.is_none_or(|max| value.len() < max)
        };
        self.rules.iter().find(matches)
    }

    /// Whether the policy Huffman codes the string literal `raw`.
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
    /// The field enters the dynamic table.
    Incremental,
    /// The field stays out of the dynamic table.
    WithoutIndexing,
    /// No intermediary may index the field either.
    NeverIndexed,
}

/// A per-field override of [`HpackPolicy::default_indexing`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexingRule {
    /// The field name the rule applies to, pseudo-headers included.
    pub name: FieldName,
    /// When set, the rule only matches values shorter than this many bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shorter_than: Option<usize>,
    /// The representation.
    pub indexing: Indexing,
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

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}
