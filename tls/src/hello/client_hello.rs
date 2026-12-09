//! The ClientHello message parsed field by field, losslessly.

use crate::hello::ParseError;
use crate::hello::reader::{Reader, put_prefixed, u16_list};

const CLIENT_HELLO: u8 = 1;

/// A ClientHello handshake message with every field kept, so [`ClientHello::to_bytes`] rebuilds
/// it exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHello {
    /// `legacy_version`: `0x0303` from every TLS 1.3 client.
    pub legacy_version: u16,
    /// The 32 random bytes.
    pub random: [u8; 32],
    /// `legacy_session_id`: 32 random bytes from browsers, for middlebox compatibility.
    pub session_id: Vec<u8>,
    /// Cipher suites in wire order, GREASE included.
    pub cipher_suites: Vec<u16>,
    /// Compression methods: `[0]` from every modern client.
    pub compression_methods: Vec<u8>,
    /// Extensions in wire order, GREASE included, or `None` when the message ends before the
    /// extensions block, as a TLS 1.2 client without extensions may send it.
    pub extensions: Option<Vec<Extension>>,
}

/// One ClientHello extension: its type and its data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    /// The extension type.
    pub kind: u16,
    /// The extension data, after the type and length.
    pub data: Vec<u8>,
}

impl ClientHello {
    /// Parses one handshake message: type, 24-bit length, body.
    ///
    /// # Errors
    ///
    /// [`ParseError::Truncated`] or [`ParseError::Malformed`] unless `message` is exactly one
    /// well-formed ClientHello.
    pub fn parse(message: &[u8]) -> Result<Self, ParseError> {
        let mut reader = Reader::new(message);
        if reader.u8()? != CLIENT_HELLO {
            return Err(ParseError::Malformed(
                "the handshake message is not a ClientHello",
            ));
        }
        let length = reader.u24()?;
        let mut body = Reader::new(reader.take(length)?);
        reader.finish()?;
        let hello = Self {
            legacy_version: body.u16()?,
            random: body.array()?,
            session_id: body.vec8()?.to_vec(),
            cipher_suites: u16_list(body.vec16()?)?,
            compression_methods: body.vec8()?.to_vec(),
            extensions: if body.is_empty() {
                None
            } else {
                Some(extensions(body.vec16()?)?)
            },
        };
        body.finish()?;
        Ok(hello)
    }

    /// Rebuilds the handshake message byte for byte.
    ///
    /// # Errors
    ///
    /// [`ParseError::Malformed`] if a field is longer than its length prefix allows.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ParseError> {
        let mut body = Vec::new();
        body.extend_from_slice(&self.legacy_version.to_be_bytes());
        body.extend_from_slice(&self.random);
        put_prefixed::<1>(&mut body, &self.session_id)?;
        let suites: Vec<u8> = self
            .cipher_suites
            .iter()
            .flat_map(|suite| suite.to_be_bytes())
            .collect();
        put_prefixed::<2>(&mut body, &suites)?;
        put_prefixed::<1>(&mut body, &self.compression_methods)?;
        if let Some(listed) = &self.extensions {
            put_prefixed::<2>(&mut body, &extension_block(listed)?)?;
        }
        let mut message = vec![CLIENT_HELLO];
        put_prefixed::<3>(&mut message, &body)?;
        Ok(message)
    }

    /// Every extension in wire order; empty when the message has no extensions block.
    #[must_use]
    pub fn extensions(&self) -> &[Extension] {
        self.extensions.as_deref().unwrap_or_default()
    }

    /// The data of the first extension of type `kind`, if the client sent one.
    #[must_use]
    pub fn extension(&self, kind: u16) -> Option<&[u8]> {
        self.extensions()
            .iter()
            .find(|extension| extension.kind == kind)
            .map(|extension| extension.data.as_slice())
    }
}

fn extension_block(listed: &[Extension]) -> Result<Vec<u8>, ParseError> {
    let mut block = Vec::new();
    for extension in listed {
        block.extend_from_slice(&extension.kind.to_be_bytes());
        put_prefixed::<2>(&mut block, &extension.data)?;
    }
    Ok(block)
}

fn extensions(bytes: &[u8]) -> Result<Vec<Extension>, ParseError> {
    let mut reader = Reader::new(bytes);
    let mut extensions = Vec::new();
    while !reader.is_empty() {
        let kind = reader.u16()?;
        let data = reader.vec16()?.to_vec();
        extensions.push(Extension { kind, data });
    }
    Ok(extensions)
}

#[cfg(test)]
mod tests {
    use super::ClientHello;
    use crate::hello::ParseError;

    /// A TLS 1.2 ClientHello that ends after its compression methods.
    const EXTENSIONLESS: [u8; 45] = [
        1, 0, 0, 41, 3, 3, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7, 0, 0, 2, 0xc0, 0x2f, 1, 0,
    ];

    #[test]
    fn an_extensionless_tls_1_2_hello_parses_and_round_trips() {
        let hello = ClientHello::parse(&EXTENSIONLESS).unwrap();
        assert_eq!(hello.legacy_version, 0x0303);
        assert_eq!(hello.cipher_suites, [0xc02f]);
        assert_eq!(hello.extensions, None);
        assert_eq!(hello.extensions(), []);
        assert_eq!(hello.to_bytes().unwrap(), EXTENSIONLESS);
    }

    #[test]
    fn a_cut_or_padded_hello_is_refused() {
        let cut = &EXTENSIONLESS[..EXTENSIONLESS.len() - 1];
        assert!(matches!(
            ClientHello::parse(cut),
            Err(ParseError::Truncated)
        ));
        let mut trailing = EXTENSIONLESS.to_vec();
        trailing.push(0);
        assert!(matches!(
            ClientHello::parse(&trailing),
            Err(ParseError::Malformed(_))
        ));
    }
}
