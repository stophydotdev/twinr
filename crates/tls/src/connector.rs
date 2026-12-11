use boring::ssl::{Ssl, SslCipher, SslConnector, SslMethod, SslRef};
use boring::x509::X509VerifyError;
use boring::x509::verify::X509CheckFlags;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::anchors;
use crate::check::{self, PROBE_HOST, PROBE_TRANSPORT_PARAMETERS};
use crate::codepoint::NamedGroup;
use crate::codepoint::{ExtensionType, TrustAnchorId};
use crate::configure::configure;
use crate::configure::{is_ffdhe, is_known_group, is_tls13};
use crate::error::{Error, Invalid};
use crate::ffi;
use crate::gap::Gap;
use crate::protocol::{Alpn, AlpsCodepoint};
use crate::quic;
use crate::roots::Roots;
use crate::spec::{Extension, ExtensionOrder, Padding, TlsSpec};

/// The TLS 1.3 suites in the order BoringSSL offers them on a CPU with AES instructions, as
/// Chrome does; without them it puts `ChaCha20` first, as Chrome does too, so a spec in this order
/// keeps that choice.
const BORINGSSL_TLS13_ORDER: [u16; 3] = [0x1301, 0x1302, 0x1303];

/// A TLS client stream over `S`.
pub type TlsStream<S> = tokio_boring::SslStream<S>;

/// Opens TLS connections that send the ClientHello a [`TlsSpec`] describes.
///
/// Certificates are always verified, and host names only against the subject alternative names,
/// as browsers do. Build one per persona and reuse it: every connection shares its context.
pub struct TlsConnector {
    connector: SslConnector,
    spec: TlsSpec,
}

impl TlsConnector {
    /// Builds a connector for `spec` that trusts `roots`, after generating its ClientHello in
    /// memory and comparing it field by field with `spec`, apart from what varies per connection.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the spec contradicts itself, [`Error::Unsupported`] with every gap if
    /// BoringSSL sends a different ClientHello or none, [`Error::NoRoots`] if `roots` hold
    /// no certificate, [`Error::Tls`] if BoringSSL refuses a setting.
    pub fn new(spec: &TlsSpec, roots: &Roots) -> Result<Self, Error> {
        let mut builder = SslConnector::builder(SslMethod::tls())?;
        let mut gaps = configure(&mut builder, spec)?;
        roots.install(&mut builder)?;
        if let Some(Extension::TrustAnchors { ids }) = spec.extension(ExtensionType(0xca34)) {
            anchors::install(&mut builder, ids)?;
        }
        let connector = Self {
            connector: builder.build(),
            spec: spec.clone(),
        };
        let probe = connector.ssl(PROBE_HOST)?;
        let hello = if spec.is_quic() {
            quic::client_hello(probe, PROBE_TRANSPORT_PARAMETERS)
        } else {
            check::client_hello(probe)
        };
        match hello {
            Ok(hello) => gaps.extend(check::compare(spec, &hello, &gaps)),
            Err(error) => gaps.push(Gap::NoClientHello(error.to_string())),
        }
        if gaps.is_empty() {
            Ok(connector)
        } else {
            Err(Error::Unsupported(gaps))
        }
    }

    /// Runs the TLS handshake for `server_name` over `stream`.
    ///
    /// `server_name` is verified against the certificate, and sent as SNI when the spec lists
    /// `server_name` and it is a DNS name: RFC 6066 allows no IP address there, so browsers
    /// send none.
    ///
    /// # Errors
    ///
    /// [`Invalid::WrongTransport`] for a QUIC spec, [`Error::Certificate`] if verification
    /// fails, [`Error::Handshake`] for any other failure.
    pub async fn connect<S>(&self, server_name: &str, stream: S) -> Result<TlsStream<S>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if self.spec.is_quic() {
            return Err(Invalid::WrongTransport.into());
        }
        tokio_boring::SslStreamBuilder::new(self.ssl(server_name)?, stream)
            .connect()
            .await
            .map_err(|error| match error.ssl().map(SslRef::verify_result) {
                Some(Err(rejected)) if rejected != X509VerifyError::INVALID_CALL => {
                    Error::Certificate(rejected.error_string())
                }
                _ => Error::Handshake(error.to_string()),
            })
    }

    pub(crate) const fn spec(&self) -> &TlsSpec {
        &self.spec
    }

    pub(crate) fn ssl(&self, server_name: &str) -> Result<Ssl, Error> {
        let mut config = self.connector.configure()?;
        config.set_use_server_name_indication(self.spec.extension(ExtensionType(0)).is_some());
        config.set_enable_ech_grease(self.spec.extension(ExtensionType(0xfe0d)).is_some());
        let mut ssl = config.into_ssl(server_name)?;
        ssl.param_mut().set_hostflags(
            X509CheckFlags::NO_PARTIAL_WILDCARDS | X509CheckFlags::NEVER_CHECK_SUBJECT,
        );
        ffi::set_client_hello_padding(&mut ssl, self.spec.padding == Padding::To512);
        let tls13: Vec<u16> = (self.spec.cipher_suites.iter())
            .filter(|suite| is_tls13(**suite) && SslCipher::from_value(suite.0).is_some())
            .map(|suite| suite.0)
            .collect();
        if !tls13.is_empty() && tls13 != BORINGSSL_TLS13_ORDER {
            ffi::set_tls13_ciphers(&mut ssl, &tls13)?;
        }
        if self.spec.extension_order == ExtensionOrder::Listed {
            let kinds = self.spec.extensions.iter().map(|listed| listed.kind().0);
            let kinds: Vec<u16> = kinds.collect();
            ffi::set_list(&mut ssl, ffi::EXTENSION_ORDER, &kinds)?;
        }
        (self.spec.extensions.iter())
            .try_for_each(|extension| per_connection(&mut ssl, extension))?;
        Ok(ssl)
    }
}

/// Applies what BoringSSL takes only per connection: ALPS, `trust_anchors`, whether GREASE
/// leads `signature_algorithms`, the groups offered and given key shares, delegated credentials,
/// `record_size_limit` and the shape of ECH GREASE.
fn per_connection(ssl: &mut SslRef, extension: &Extension) -> Result<(), Error> {
    let codes = |groups: &[NamedGroup], keep: fn(NamedGroup) -> bool| -> Vec<u16> {
        let kept = groups.iter().filter(|group| keep(**group));
        kept.map(|group| group.0).collect()
    };
    if let Extension::ApplicationSettings {
        codepoint,
        protocols,
    } = extension
    {
        ffi::set_alps_use_new_codepoint(ssl, *codepoint == AlpsCodepoint::New);
        for alps in protocols {
            ffi::add_application_settings(ssl, alps.protocol.id(), &alps.settings.0)?;
        }
    } else if let Extension::TrustAnchors { ids } = extension {
        ffi::set_requested_trust_anchors(ssl, &TrustAnchorId::wire_list(ids)?)?;
    } else if let Extension::SignatureAlgorithms { grease, .. } = extension {
        ffi::set_grease_signature_algorithm(ssl, *grease);
    } else if let Extension::SupportedGroups { groups } = extension
        && groups.iter().copied().any(is_ffdhe)
    {
        let offered = codes(groups, |group| is_known_group(group) || is_ffdhe(group));
        ffi::set_list(ssl, ffi::CLIENT_HELLO_GROUPS, &offered)?;
    } else if let Extension::KeyShare { groups } = extension
        && groups.iter().copied().any(is_known_group)
    {
        ffi::set_list(ssl, ffi::KEY_SHARES, &codes(groups, is_known_group))?;
    } else if let Extension::DelegatedCredentials { schemes } = extension {
        let schemes: Vec<u16> = schemes.iter().map(|scheme| scheme.0).collect();
        ffi::set_list(ssl, ffi::DELEGATED_CREDENTIALS, &schemes)?;
    } else if let Extension::RecordSizeLimit { limit } = extension {
        ffi::set_record_size_limit(ssl, *limit)?;
    } else if let Extension::EncryptedClientHello {
        payload_length,
        random_aead,
    } = extension
    {
        ffi::set_ech_grease_shape(ssl, payload_length.unwrap_or_default(), *random_aead);
    }
    Ok(())
}

/// The ALPN protocol the server chose, if it chose one this crate knows.
#[must_use]
pub fn negotiated_alpn<S>(stream: &TlsStream<S>) -> Option<Alpn> {
    known_alpn(stream.ssl().selected_alpn_protocol()?)
}

pub(crate) fn known_alpn(chosen: &[u8]) -> Option<Alpn> {
    [Alpn::H2, Alpn::Http11, Alpn::H3]
        .into_iter()
        .find(|protocol| protocol.id() == chosen)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod firefox;

#[cfg(test)]
mod delegated;
