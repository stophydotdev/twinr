//! Raw bytes in a view, written as lowercase hex.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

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
        let bytes: Option<Vec<u8>> = rest
            .is_empty()
            .then(|| pairs.iter().map(|&[high, low]| byte(high, low)).collect())
            .flatten();
        bytes
            .map(Self)
            .ok_or("expected an even number of hex digits")
    }
}

fn byte(high: u8, low: u8) -> Option<u8> {
    let value = (char::from(high).to_digit(16)? << 4) | char::from(low).to_digit(16)?;
    u8::try_from(value).ok()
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
