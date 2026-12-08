//! HPACK decoding (RFC 7541) that keeps how the client encoded each header.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::http2::{HeaderBlock, huffman};
use crate::wire::{Reader, to_usize};

/// One decoded header and how the client encoded it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderField {
    /// The header name.
    pub name: String,
    /// The header value.
    pub value: String,
    /// The HPACK representation.
    pub hpack: Representation,
    /// The table index: of the whole field when `indexed`, of the name for a literal with an indexed name.
    /// 1 to 61 is the static table, 62 and up the dynamic table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<u32>,
    /// Whether the literal name was Huffman-coded; absent when the name came from a table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_huffman: Option<bool>,
    /// Whether the literal value was Huffman-coded; absent for an indexed field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_huffman: Option<bool>,
}

/// How HPACK encoded a header field (RFC 7541 section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Representation {
    /// The whole field came from a table.
    Indexed,
    /// A literal the decoder adds to its dynamic table.
    IncrementalIndexing,
    /// A literal left out of the dynamic table.
    WithoutIndexing,
    /// A literal no intermediary may ever index.
    NeverIndexed,
}

const DEFAULT_TABLE_SIZE: usize = 4096;
const ENTRY_OVERHEAD: usize = 32;

const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// An HPACK decoder: the dynamic table, newest entry first.
pub(crate) struct Decoder {
    entries: VecDeque<(String, String)>,
    size: usize,
    capacity: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            capacity: DEFAULT_TABLE_SIZE,
        }
    }
}

impl Decoder {
    /// Decodes a whole header block into `headers`, in wire order.
    pub(crate) fn decode(&mut self, block: &[u8], headers: &mut HeaderBlock) -> Result<(), Error> {
        let mut reader = Reader::new(block);
        while !reader.is_empty() {
            self.next(&mut reader, headers)?;
        }
        Ok(())
    }

    /// Decodes one representation, chosen by the leading bits of its first byte (RFC 7541 section 6).
    fn next(&mut self, reader: &mut Reader<'_>, headers: &mut HeaderBlock) -> Result<(), Error> {
        let field = match reader.peek()?.leading_zeros() {
            0 => self.indexed(reader)?,
            1 => {
                let field = self.literal(reader, 6, Representation::IncrementalIndexing)?;
                self.insert(field.name.clone(), field.value.clone());
                field
            }
            2 => {
                let size = integer(reader, 5)?;
                self.capacity = to_usize(size)?;
                self.evict();
                headers.table_size_updates.push(size);
                return Ok(());
            }
            3 => self.literal(reader, 4, Representation::NeverIndexed)?,
            _ => self.literal(reader, 4, Representation::WithoutIndexing)?,
        };
        headers.fields.push(field);
        Ok(())
    }

    fn indexed(&self, reader: &mut Reader<'_>) -> Result<HeaderField, Error> {
        let index = integer(reader, 7)?;
        let (name, value) = self.entry(index)?;
        Ok(HeaderField {
            name,
            value,
            hpack: Representation::Indexed,
            index: Some(index),
            name_huffman: None,
            value_huffman: None,
        })
    }

    fn literal(
        &self,
        reader: &mut Reader<'_>,
        prefix_bits: u32,
        hpack: Representation,
    ) -> Result<HeaderField, Error> {
        let index = integer(reader, prefix_bits)?;
        let (name, name_huffman) = if index == 0 {
            let (name, huffman) = string(reader)?;
            (name, Some(huffman))
        } else {
            (self.entry(index)?.0, None)
        };
        let (value, value_huffman) = string(reader)?;
        Ok(HeaderField {
            name,
            value,
            hpack,
            index: (index != 0).then_some(index),
            name_huffman,
            value_huffman: Some(value_huffman),
        })
    }

    fn entry(&self, index: u32) -> Result<(String, String), Error> {
        let position = to_usize(index)?
            .checked_sub(1)
            .ok_or(Error::Malformed("HPACK index 0"))?;
        let found = match position.checked_sub(STATIC_TABLE.len()) {
            None => STATIC_TABLE
                .get(position)
                .map(|&(name, value)| (name.to_owned(), value.to_owned())),
            Some(dynamic) => self.entries.get(dynamic).cloned(),
        };
        found.ok_or(Error::Malformed("an HPACK index past the end of the table"))
    }

    fn insert(&mut self, name: String, value: String) {
        self.size += name.len() + value.len() + ENTRY_OVERHEAD;
        self.entries.push_front((name, value));
        self.evict();
    }

    fn evict(&mut self) {
        while self.size > self.capacity
            && let Some((name, value)) = self.entries.pop_back()
        {
            self.size -= name.len() + value.len() + ENTRY_OVERHEAD;
        }
    }
}

fn integer(reader: &mut Reader<'_>, prefix_bits: u32) -> Result<u32, Error> {
    let limit = (1 << prefix_bits) - 1;
    let mut value = u32::from(reader.u8()?) & limit;
    if value < limit {
        return Ok(value);
    }
    for shift in [0, 7, 14, 21] {
        let byte = reader.u8()?;
        value = value
            .checked_add(u32::from(byte & 0x7f) << shift)
            .ok_or(Error::Malformed("an HPACK integer overflows"))?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Error::Malformed("an HPACK integer runs past 28 bits"))
}

fn string(reader: &mut Reader<'_>) -> Result<(String, bool), Error> {
    let huffman = reader.peek()? & 0x80 != 0;
    let length = to_usize(integer(reader, 7)?)?;
    let raw = reader.take(length)?;
    let bytes = if huffman {
        huffman::decode(raw)?
    } else {
        raw.to_vec()
    };
    Ok((String::from_utf8_lossy(&bytes).into_owned(), huffman))
}

#[cfg(test)]
mod tests {
    use super::{Decoder, Representation};
    use crate::hex;
    use crate::http2::HeaderBlock;

    fn decode(decoder: &mut Decoder, block: &str) -> HeaderBlock {
        let mut headers = HeaderBlock::default();
        decoder
            .decode(&hex::decode(block).unwrap(), &mut headers)
            .unwrap();
        headers
    }

    fn pairs(headers: &HeaderBlock) -> Vec<(&str, &str)> {
        headers
            .fields
            .iter()
            .map(|field| (field.name.as_str(), field.value.as_str()))
            .collect()
    }

    #[test]
    fn decodes_rfc_7541_appendix_c4_requests_with_the_dynamic_table() {
        let mut decoder = Decoder::default();
        let first = decode(&mut decoder, "828684418cf1e3c2e5f23a6ba0ab90f4ff");
        assert_eq!(
            pairs(&first),
            [
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com")
            ]
        );
        let authority = &first.fields[3];
        assert_eq!(authority.hpack, Representation::IncrementalIndexing);
        assert_eq!(
            (
                authority.index,
                authority.name_huffman,
                authority.value_huffman
            ),
            (Some(1), None, Some(true))
        );
        let second = decode(&mut decoder, "828684be5886a8eb10649cbf");
        assert_eq!(second.fields[3].index, Some(62));
        assert_eq!(pairs(&second)[4], ("cache-control", "no-cache"));
        let third = decode(
            &mut decoder,
            "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf",
        );
        assert_eq!(pairs(&third)[4], ("custom-key", "custom-value"));
        assert_eq!(third.fields[3].index, Some(63));
        assert_eq!(third.fields[4].name_huffman, Some(true));
        assert_eq!(decoder.size, 164);
    }
}
