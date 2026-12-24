use serde::{Deserialize, Serialize};

use crate::hello::codepoint::{Codepoint, extension_name, kind};
use crate::hello::reader::Reader;
use crate::hello::{Extension, Hex, ParseError};

/// One extension as a view shows it: decoded where the format is known, raw otherwise.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionView {
    /// The extension type, or `"GREASE"`.
    #[serde(rename = "type")]
    pub kind: Codepoint,
    /// The extension name from [`extension_name`].
    pub name: String,
    /// Length of the extension data in bytes.
    pub length: usize,
    /// The data, as one JSON key named for the variant, such as `"groups"`.
    #[serde(flatten)]
    pub body: ExtensionBody,
}

/// An extension's data, with random bytes reduced to lengths; the raw records keep them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionBody {
    /// `server_name`: the host names.
    ServerNames(Vec<String>),
    /// `supported_groups`: named groups in order.
    Groups(Vec<Codepoint>),
    /// `key_share`: one entry per group the client sent a key for.
    KeyShares(Vec<KeyShare>),
    /// `signature_algorithms`, `delegated_credentials` or `compress_certificate`.
    Algorithms(Vec<Codepoint>),
    /// ALPN, or ALPS at either codepoint: protocol names.
    Protocols(Vec<String>),
    /// `supported_versions`.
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
    /// `padding`: whether every byte was zero.
    Zeros(bool),
    /// `renegotiation_info`: the `renegotiated_connection` field.
    RenegotiatedConnection(Hex),
    /// `session_ticket`: the ticket.
    Ticket(Hex),
    /// `pre_shared_key`: the sessions offered.
    PreSharedKey(Vec<Identity>),
    /// Any other extension, or one whose data did not parse: the raw data.
    Data(Hex),
}

/// One `key_share` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyShare {
    /// The named group.
    pub group: Codepoint,
    /// Length of the key exchange bytes.
    pub length: usize,
}

/// One session a `pre_shared_key` extension offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    /// Length of the ticket.
    pub ticket_length: usize,
    /// Length of the binder, the hash length of the session's cipher suite.
    pub binder_length: usize,
}

/// The `encrypted_client_hello` extension; an outer ECH looks the same whether GREASE or real.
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
    /// Shows `extension`.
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

fn decode(kind: u16, data: &[u8]) -> Result<ExtensionBody, ParseError> {
    let mut reader = Reader::new(data);
    let body = match kind {
        kind::SERVER_NAME => ExtensionBody::ServerNames(server_names(reader.vec16()?)?),
        kind::STATUS_REQUEST => ExtensionBody::StatusRequest(status_request(&mut reader)?),
        kind::SUPPORTED_GROUPS => ExtensionBody::Groups(codepoints(reader.vec16()?)?),
        kind::EC_POINT_FORMATS => ExtensionBody::Formats(reader.vec8()?.to_vec()),
        kind::SIGNATURE_ALGORITHMS | kind::DELEGATED_CREDENTIALS => {
            ExtensionBody::Algorithms(codepoints(reader.vec16()?)?)
        }
        kind::COMPRESS_CERTIFICATE => ExtensionBody::Algorithms(codepoints(reader.vec8()?)?),
        kind::ALPN | kind::ALPS_OLD | kind::ALPS => {
            ExtensionBody::Protocols(protocols(reader.vec16()?)?)
        }
        kind::PADDING => ExtensionBody::Zeros(reader.rest().iter().all(|byte| *byte == 0)),
        kind::RECORD_SIZE_LIMIT => ExtensionBody::Limit(reader.u16()?),
        kind::SESSION_TICKET => ExtensionBody::Ticket(Hex(reader.rest().to_vec())),
        kind::SUPPORTED_VERSIONS => ExtensionBody::Versions(codepoints(reader.vec8()?)?),
        kind::PSK_KEY_EXCHANGE_MODES => ExtensionBody::Modes(reader.vec8()?.to_vec()),
        kind::PRE_SHARED_KEY => ExtensionBody::PreSharedKey(identities(&mut reader)?),
        kind::KEY_SHARE => ExtensionBody::KeyShares(key_shares(reader.vec16()?)?),
        kind::ENCRYPTED_CLIENT_HELLO => ExtensionBody::Ech(ech(&mut reader)?),
        kind::RENEGOTIATION_INFO => {
            ExtensionBody::RenegotiatedConnection(Hex(reader.vec8()?.to_vec()))
        }
        _ => ExtensionBody::Data(Hex(reader.rest().to_vec())),
    };
    reader.finish()?;
    Ok(body)
}

fn codepoints(bytes: &[u8]) -> Result<Vec<Codepoint>, ParseError> {
    Reader::new(bytes).items(|reader| reader.u16().map(Codepoint::from))
}

fn protocols(bytes: &[u8]) -> Result<Vec<String>, ParseError> {
    Reader::new(bytes).items(|reader| Ok(String::from_utf8_lossy(reader.vec8()?).into_owned()))
}

fn server_names(bytes: &[u8]) -> Result<Vec<String>, ParseError> {
    Reader::new(bytes).items(|reader| {
        reader.u8()?;
        Ok(String::from_utf8_lossy(reader.vec16()?).into_owned())
    })
}

fn key_shares(bytes: &[u8]) -> Result<Vec<KeyShare>, ParseError> {
    Reader::new(bytes).items(|reader| {
        let group = Codepoint::from(reader.u16()?);
        let length = reader.vec16()?.len();
        Ok(KeyShare { group, length })
    })
}

fn identities(reader: &mut Reader<'_>) -> Result<Vec<Identity>, ParseError> {
    let tickets = Reader::new(reader.vec16()?).items(|reader| {
        let length = reader.vec16()?.len();
        reader.u16()?;
        reader.u16()?;
        Ok(length)
    })?;
    let binders = Reader::new(reader.vec16()?).items(|reader| Ok(reader.vec8()?.len()))?;
    if tickets.len() != binders.len() {
        return Err(ParseError::Malformed("a session offered without a binder"));
    }
    let offered = tickets.into_iter().zip(binders);
    let identity = |(ticket_length, binder_length)| Identity {
        ticket_length,
        binder_length,
    };
    Ok(offered.map(identity).collect())
}

fn status_request(reader: &mut Reader<'_>) -> Result<StatusRequest, ParseError> {
    Ok(StatusRequest {
        status_type: reader.u8()?,
        responder_id_list: Hex(reader.vec16()?.to_vec()),
        request_extensions: Hex(reader.vec16()?.to_vec()),
    })
}

fn ech(reader: &mut Reader<'_>) -> Result<Ech, ParseError> {
    match reader.u8()? {
        0 => Ok(Ech::Outer {
            kdf: reader.u16()?,
            aead: reader.u16()?,
            config_id: reader.u8()?,
            enc_length: reader.vec16()?.len(),
            payload_length: reader.vec16()?.len(),
        }),
        1 => Ok(Ech::Inner),
        _ => Err(ParseError::Malformed("unknown encrypted_client_hello type")),
    }
}

#[cfg(test)]
mod tests {
    use super::{ExtensionBody, ExtensionView, Identity};
    use crate::hello::{Codepoint, Extension, Hex};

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
        let psk = [0, 8, 0, 2, 7, 7, 0, 0, 0, 9, 0, 3, 2, 1, 1];
        let offered = Identity {
            ticket_length: 2,
            binder_length: 2,
        };
        assert_eq!(body(41, &psk), ExtensionBody::PreSharedKey(vec![offered]));
        assert_eq!(
            body(10, &[0, 3, 0]),
            ExtensionBody::Data(Hex(vec![0, 3, 0]))
        );
    }
}
