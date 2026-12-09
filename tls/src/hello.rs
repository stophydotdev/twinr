//! The ClientHello on the wire: read from its records, parsed losslessly, and decoded into views.
//!
//! [`TlsConnector::new`](crate::TlsConnector::new) checks the ClientHello it generates with this
//! parser, and twinr-capture records what a real browser sent with it.

mod client_hello;
mod codepoint;
mod extension;
mod reader;
mod record;

use std::fmt;
use std::str::FromStr;
use std::{error, io};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

pub use client_hello::{ClientHello, Extension};
pub use codepoint::{Codepoint, extension_name, is_grease, kind};
pub use extension::{Ech, ExtensionBody, ExtensionView, KeyShare, StatusRequest};
pub use record::{HelloRecords, read_client_hello};

/// Why bytes did not hold a ClientHello.
#[derive(Debug)]
pub enum ParseError {
    /// The bytes ended inside a field.
    Truncated,
    /// The bytes break the wire format; the text names the broken rule.
    Malformed(&'static str),
    /// Reading the records failed.
    Io(io::Error),
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => formatter.write_str("the bytes ended inside a field"),
            Self::Malformed(rule) => write!(formatter, "malformed: {rule}"),
            Self::Io(error) => write!(formatter, "i/o: {error}"),
        }
    }
}

impl error::Error for ParseError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Self::Truncated | Self::Malformed(_) => None,
            Self::Io(error) => Some(error),
        }
    }
}

impl From<io::Error> for ParseError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Bytes kept exactly, shown and serialized as a lowercase hex string.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Hex(pub Vec<u8>);

impl fmt::Display for Hex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .try_for_each(|byte| write!(formatter, "{byte:02x}"))
    }
}

impl FromStr for Hex {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (pairs, rest) = text.as_bytes().as_chunks::<2>();
        let digit = |digit: u8| char::from(digit).to_digit(16);
        let bytes = pairs.iter().map(|&[high, low]| {
            let value = digit(high)? << 4 | digit(low)?;
            u8::try_from(value).ok()
        });
        let bytes: Option<Vec<u8>> = rest.is_empty().then(|| bytes.collect()).flatten();
        bytes
            .map(Self)
            .ok_or("expected an even number of hex digits")
    }
}

impl Serialize for Hex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Hex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::Hex;

    #[test]
    fn hex_round_trips_and_rejects_odd_or_foreign_digits() {
        let bytes: Hex = "00ff0a".parse().unwrap();
        assert_eq!(bytes.0, [0x00, 0xff, 0x0a]);
        assert_eq!(bytes.to_string(), "00ff0a");
        assert!("0".parse::<Hex>().is_err());
        assert!("zz".parse::<Hex>().is_err());
    }
}
