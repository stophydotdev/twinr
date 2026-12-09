use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::Invalid;
use crate::hello::Hex;

macro_rules! codepoints {
    ($($(#[$doc:meta])* $name:ident,)*) => {$(
        $(#[$doc])*
        ///
        /// Serialized as a `0x`-prefixed hex string, such as `"0x11ec"`, so diffs read like captures.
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
                text.strip_prefix("0x")
                    .filter(|digits| {
                        (1..=4).contains(&digits.len())
                            && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
                    })
                    .and_then(|digits| u16::from_str_radix(digits, 16).ok())
                    .map(Self)
                    .ok_or_else(|| format!("expected a hex codepoint such as \"0x1301\", got {text:?}"))
            }
        }
    )*};
}

codepoints! {
    /// A cipher suite, such as `0x1301` for `TLS_AES_128_GCM_SHA256`.
    CipherSuite,
    /// A key exchange group, such as `0x11ec` for `X25519MLKEM768`.
    NamedGroup,
    /// A signature scheme, such as `0x0403` for `ecdsa_secp256r1_sha256`.
    SignatureScheme,
    /// A ClientHello extension type, such as `0x0000` for `server_name`.
    ExtensionType,
}

/// A trust anchor ID from `trust_anchors`: the bytes of a relative OID, serialized as hex.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "Hex", try_from = "Hex")]
pub struct TrustAnchorId(pub Vec<u8>);

impl From<TrustAnchorId> for Hex {
    fn from(id: TrustAnchorId) -> Self {
        Self(id.0)
    }
}

impl TryFrom<Hex> for TrustAnchorId {
    type Error = &'static str;

    fn try_from(hex: Hex) -> Result<Self, Self::Error> {
        if hex.0.is_empty() {
            Err("a trust anchor ID holds at least one byte")
        } else {
            Ok(Self(hex.0))
        }
    }
}

impl TrustAnchorId {
    /// `ids` as BoringSSL takes them and `trust_anchors` carries them after its 16-bit length:
    /// each ID behind an 8-bit length.
    pub(crate) fn wire_list(ids: &[Self]) -> Result<Vec<u8>, Invalid> {
        let mut list = Vec::new();
        for id in ids {
            list.push(u8::try_from(id.0.len()).map_err(|_| Invalid::TrustAnchorTooLong)?);
            list.extend_from_slice(&id.0);
        }
        u16::try_from(list.len())
            .map(|_| list)
            .map_err(|_| Invalid::TrustAnchorTooLong)
    }
}

#[cfg(test)]
mod tests {
    use super::{CipherSuite, TrustAnchorId};

    #[test]
    fn codepoints_are_hex_strings() {
        let json = serde_json::to_string(&CipherSuite(0x1301)).unwrap();
        assert_eq!(json, "\"0x1301\"");
        assert_eq!(
            serde_json::from_str::<CipherSuite>(&json).unwrap().0,
            0x1301
        );
        assert_eq!(
            serde_json::from_str::<CipherSuite>("\"0x2f\"").unwrap().0,
            0x2f
        );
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
    fn trust_anchor_ids_are_hex_strings() {
        let id: TrustAnchorId = serde_json::from_str("\"82df130201\"").unwrap();
        assert_eq!(id.0, [0x82, 0xdf, 0x13, 0x02, 0x01]);
        assert_eq!(serde_json::to_string(&id).unwrap(), "\"82df130201\"");
        for text in ["\"82d\"", "\"\""] {
            assert!(
                serde_json::from_str::<TrustAnchorId>(text).is_err(),
                "{text}"
            );
        }
    }
}
