//! Open IANA registries a ClientHello draws from, one type each so a persona cannot mix them up.
//!
//! Each serializes as a `0x`-prefixed hex string, such as `"0x11ec"`, so persona diffs read like captures.

use std::fmt;

use serde::{Deserialize, Serialize};

macro_rules! codepoint {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(into = "String", try_from = "String")]
        pub struct $name(pub u16);

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{:#06x}", self.0)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.to_string()
            }
        }

        impl TryFrom<String> for $name {
            type Error = String;

            fn try_from(text: String) -> Result<Self, Self::Error> {
                parse_hex(&text).map(Self)
            }
        }
    };
}

codepoint! {
    /// A cipher suite, such as `0x1301` for `TLS_AES_128_GCM_SHA256`. GREASE values are not listed;
    /// [`TlsSpec::grease`](crate::TlsSpec::grease) adds them.
    CipherSuite
}

codepoint! {
    /// A key exchange group, such as `0x11ec` for `X25519MLKEM768` or `0x001d` for `x25519`.
    NamedGroup
}

codepoint! {
    /// A signature scheme, such as `0x0403` for `ecdsa_secp256r1_sha256`.
    SignatureScheme
}

codepoint! {
    /// A ClientHello extension type, such as `0x0000` for `server_name`.
    ExtensionType
}

fn parse_hex(text: &str) -> Result<u16, String> {
    text.strip_prefix("0x")
        .filter(|digits| {
            (1..=4).contains(&digits.len()) && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
        })
        .and_then(|digits| u16::from_str_radix(digits, 16).ok())
        .ok_or_else(|| format!("expected a hex codepoint such as \"0x1301\", got {text:?}"))
}

/// A trust anchor ID from the `trust_anchors` extension: the bytes of a relative OID, as hex.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct TrustAnchorId(pub Vec<u8>);

impl From<TrustAnchorId> for String {
    fn from(id: TrustAnchorId) -> Self {
        id.0.iter()
            .flat_map(|byte| [byte >> 4, byte & 0x0f])
            .filter_map(|nibble| char::from_digit(u32::from(nibble), 16))
            .collect()
    }
}

impl TrustAnchorId {
    /// `ids` as BoringSSL takes them and `trust_anchors` carries them after its 16-bit length:
    /// each ID behind an 8-bit length. `None` when an ID or the list is too long to frame.
    pub(crate) fn wire_list(ids: &[Self]) -> Option<Vec<u8>> {
        let mut list = Vec::new();
        for id in ids {
            list.push(u8::try_from(id.0.len()).ok()?);
            list.extend_from_slice(&id.0);
        }
        u16::try_from(list.len()).is_ok().then_some(list)
    }
}

impl TryFrom<String> for TrustAnchorId {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let digits: Option<Vec<u8>> = text
            .chars()
            .map(|digit| {
                digit
                    .to_digit(16)
                    .and_then(|value| u8::try_from(value).ok())
            })
            .collect();
        let digits = digits
            .filter(|digits| !digits.is_empty() && digits.len().is_multiple_of(2))
            .ok_or_else(|| format!("expected an even number of hex digits, got {text:?}"))?;
        Ok(Self(
            digits
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[high, low]| high << 4 | low)
                .collect(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{CipherSuite, TrustAnchorId};

    #[test]
    fn codepoints_round_trip_as_hex() {
        let json = serde_json::to_string(&CipherSuite(0x1301)).unwrap();
        assert_eq!(json, "\"0x1301\"");
        assert_eq!(
            serde_json::from_str::<CipherSuite>(&json).unwrap(),
            CipherSuite(0x1301)
        );
        assert_eq!(
            serde_json::from_str::<CipherSuite>("\"0x2f\"").unwrap(),
            CipherSuite(0x002f)
        );
    }

    #[test]
    fn malformed_codepoints_are_rejected() {
        for text in [
            "\"1301\"",
            "\"0x\"",
            "\"0x10000\"",
            "\"0xzz\"",
            "\"0x+1\"",
            "4865",
        ] {
            assert!(serde_json::from_str::<CipherSuite>(text).is_err(), "{text}");
        }
    }

    #[test]
    fn trust_anchor_ids_round_trip_as_hex() {
        let id: TrustAnchorId = serde_json::from_str("\"82df130201\"").unwrap();
        assert_eq!(id.0, [0x82, 0xdf, 0x13, 0x02, 0x01]);
        assert_eq!(serde_json::to_string(&id).unwrap(), "\"82df130201\"");
        assert!(serde_json::from_str::<TrustAnchorId>("\"82d\"").is_err());
    }
}
