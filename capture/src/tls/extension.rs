//! Each ClientHello extension as a capture shows it: decoded where the format is known, raw otherwise.

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::hex::Hex;
use crate::tls::Extension;
use crate::tls::codepoint::{self, Codepoint, extension_name};
use crate::wire::{Reader, u16_list};

/// One extension in wire order: type, name, data length, and the data decoded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionView {
    /// The extension type, or `"GREASE"`.
    #[serde(rename = "type")]
    pub kind: Codepoint,
    /// The extension name from [`extension_name`].
    pub name: String,
    /// Length of the extension data in bytes.
    pub length: usize,
    /// The data, as one JSON key named for the variant, such as `"groups": [...]`.
    #[serde(flatten)]
    pub body: ExtensionBody,
}

/// An extension's data, decoded. Random bytes are reduced to lengths; the raw records keep them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionBody {
    /// `server_name`: the host names.
    ServerNames(Vec<String>),
    /// `supported_groups`: named groups in order.
    Groups(Vec<Codepoint>),
    /// `key_share`: one entry per group the client sent a key for.
    KeyShares(Vec<KeyShare>),
    /// `signature_algorithms`, `delegated_credentials` or `compress_certificate`: algorithms in order.
    Algorithms(Vec<Codepoint>),
    /// ALPN, or ALPS under either codepoint (17513, 17613): protocol names in order.
    Protocols(Vec<String>),
    /// `supported_versions`, in order.
    Versions(Vec<Codepoint>),
    /// `psk_key_exchange_modes`.
    Modes(Vec<u8>),
    /// `ec_point_formats`.
    Formats(Vec<u8>),
    /// `encrypted_client_hello`.
    Ech(Ech),
    /// `status_request`.
    StatusRequest(StatusRequest),
    /// `record_size_limit`.
    Limit(u16),
    /// `padding`: whether every byte was zero. The padding length is the extension length.
    Zeros(bool),
    /// `renegotiation_info`: the `renegotiated_connection` field, empty on a first handshake.
    RenegotiatedConnection(Hex),
    /// `session_ticket`: the ticket, empty when the client holds none.
    Ticket(Hex),
    /// Any other extension, or one whose data did not parse: the raw data.
    Data(Hex),
}

/// One `key_share` entry: the group and the length of its key share.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyShare {
    /// The named group.
    pub group: Codepoint,
    /// Length of the key exchange bytes.
    pub length: usize,
}

/// The `encrypted_client_hello` extension.
///
/// An outer ECH looks the same whether it is GREASE or real. This server publishes no ECH config, so any outer ECH it receives is GREASE.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Ech {
    /// The outer ClientHello's extension.
    Outer {
        /// HPKE KDF id.
        kdf: u16,
        /// HPKE AEAD id.
        aead: u16,
        /// The config id, random under GREASE.
        config_id: u8,
        /// Length of the HPKE encapsulated key.
        enc_length: usize,
        /// Length of the encrypted payload.
        payload_length: usize,
    },
    /// The marker a client puts inside an encrypted ClientHello.
    Inner,
}

/// The `status_request` extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusRequest {
    /// 1 for OCSP.
    pub status_type: u8,
    /// The responder ids, empty from browsers.
    pub responder_id_list: Hex,
    /// The request extensions, empty from browsers.
    pub request_extensions: Hex,
}

impl ExtensionView {
    /// Shows `extension`, decoding its data when the format is known and keeping the raw data otherwise.
    #[must_use]
    pub fn new(extension: &Extension) -> Self {
        let body = decode(extension.kind, &extension.data)
            .unwrap_or_else(|_| ExtensionBody::Data(Hex(extension.data.clone())));
        Self {
            kind: Codepoint::from(extension.kind),
            name: extension_name(extension.kind).to_owned(),
            length: extension.data.len(),
            body,
        }
    }
}

fn decode(kind: u16, data: &[u8]) -> Result<ExtensionBody, Error> {
    let mut reader = Reader::new(data);
    let body = match kind {
        codepoint::SERVER_NAME => ExtensionBody::ServerNames(server_names(reader.vec16()?)?),
        codepoint::STATUS_REQUEST => ExtensionBody::StatusRequest(status_request(&mut reader)?),
        codepoint::SUPPORTED_GROUPS => ExtensionBody::Groups(codepoints(reader.vec16()?)?),
        codepoint::EC_POINT_FORMATS => ExtensionBody::Formats(reader.vec8()?.to_vec()),
        codepoint::SIGNATURE_ALGORITHMS | codepoint::DELEGATED_CREDENTIALS => {
            ExtensionBody::Algorithms(codepoints(reader.vec16()?)?)
        }
        codepoint::COMPRESS_CERTIFICATE => ExtensionBody::Algorithms(codepoints(reader.vec8()?)?),
        codepoint::ALPN | codepoint::ALPS_OLD | codepoint::ALPS => {
            ExtensionBody::Protocols(protocols(reader.vec16()?)?)
        }
        codepoint::PADDING => ExtensionBody::Zeros(reader.rest().iter().all(|byte| *byte == 0)),
        codepoint::RECORD_SIZE_LIMIT => ExtensionBody::Limit(reader.u16()?),
        codepoint::SESSION_TICKET => ExtensionBody::Ticket(Hex(reader.rest().to_vec())),
        codepoint::SUPPORTED_VERSIONS => ExtensionBody::Versions(codepoints(reader.vec8()?)?),
        codepoint::PSK_KEY_EXCHANGE_MODES => ExtensionBody::Modes(reader.vec8()?.to_vec()),
        codepoint::KEY_SHARE => ExtensionBody::KeyShares(key_shares(reader.vec16()?)?),
        codepoint::ENCRYPTED_CLIENT_HELLO => ExtensionBody::Ech(ech(&mut reader)?),
        codepoint::RENEGOTIATION_INFO => {
            ExtensionBody::RenegotiatedConnection(Hex(reader.vec8()?.to_vec()))
        }
        _ => ExtensionBody::Data(Hex(reader.rest().to_vec())),
    };
    reader.finish()?;
    Ok(body)
}

fn codepoints(bytes: &[u8]) -> Result<Vec<Codepoint>, Error> {
    Ok(u16_list(bytes)?.into_iter().map(Codepoint::from).collect())
}

fn protocols(bytes: &[u8]) -> Result<Vec<String>, Error> {
    let mut reader = Reader::new(bytes);
    let mut names = Vec::new();
    while !reader.is_empty() {
        names.push(String::from_utf8_lossy(reader.vec8()?).into_owned());
    }
    Ok(names)
}

fn server_names(bytes: &[u8]) -> Result<Vec<String>, Error> {
    let mut reader = Reader::new(bytes);
    let mut names = Vec::new();
    while !reader.is_empty() {
        reader.u8()?;
        names.push(String::from_utf8_lossy(reader.vec16()?).into_owned());
    }
    Ok(names)
}

fn key_shares(bytes: &[u8]) -> Result<Vec<KeyShare>, Error> {
    let mut reader = Reader::new(bytes);
    let mut shares = Vec::new();
    while !reader.is_empty() {
        let group = Codepoint::from(reader.u16()?);
        let length = reader.vec16()?.len();
        shares.push(KeyShare { group, length });
    }
    Ok(shares)
}

fn status_request(reader: &mut Reader<'_>) -> Result<StatusRequest, Error> {
    Ok(StatusRequest {
        status_type: reader.u8()?,
        responder_id_list: Hex(reader.vec16()?.to_vec()),
        request_extensions: Hex(reader.vec16()?.to_vec()),
    })
}

fn ech(reader: &mut Reader<'_>) -> Result<Ech, Error> {
    match reader.u8()? {
        0 => Ok(Ech::Outer {
            kdf: reader.u16()?,
            aead: reader.u16()?,
            config_id: reader.u8()?,
            enc_length: reader.vec16()?.len(),
            payload_length: reader.vec16()?.len(),
        }),
        1 => Ok(Ech::Inner),
        _ => Err(Error::Malformed("unknown encrypted_client_hello type")),
    }
}

#[cfg(test)]
mod tests {
    use super::{ExtensionBody, ExtensionView};
    use crate::hex::Hex;
    use crate::tls::{Codepoint, Extension};

    fn body(kind: u16, data: &[u8]) -> ExtensionBody {
        ExtensionView::new(&Extension {
            kind,
            data: data.to_vec(),
        })
        .body
    }

    #[test]
    fn decodes_extensions_chromium_skips_and_keeps_malformed_ones_raw() {
        assert_eq!(body(28, &[0x40, 0x01]), ExtensionBody::Limit(16_385));
        assert_eq!(
            body(34, &[0, 4, 4, 3, 5, 3]),
            ExtensionBody::Algorithms(vec![Codepoint::Value(0x0403), Codepoint::Value(0x0503)])
        );
        assert_eq!(body(21, &[0; 7]), ExtensionBody::Zeros(true));
        assert_eq!(
            body(17_513, &[0, 3, 2, b'h', b'2']),
            ExtensionBody::Protocols(vec!["h2".to_owned()])
        );
        assert_eq!(
            body(10, &[0, 3, 0]),
            ExtensionBody::Data(Hex(vec![0, 3, 0]))
        );
    }
}
