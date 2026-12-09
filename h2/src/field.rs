//! Header fields as raw bytes, the unit HPACK compresses and requests carry in order.

use std::fmt;

use bytes::Bytes;

/// One header field: a lowercase name and a value, as raw bytes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Field {
    /// The name, lowercase on HTTP/2.
    pub name: Bytes,
    /// The value.
    pub value: Bytes,
}

impl Field {
    /// A field from anything that converts into [`Bytes`], such as `&'static str` or `String`.
    #[must_use]
    pub fn new(name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }

    /// What RFC 7541 charges this field against a dynamic table: name, value and 32 bytes.
    #[must_use]
    pub fn size(&self) -> usize {
        self.name.len() + self.value.len() + 32
    }
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {}",
            String::from_utf8_lossy(&self.name),
            String::from_utf8_lossy(&self.value)
        )
    }
}
