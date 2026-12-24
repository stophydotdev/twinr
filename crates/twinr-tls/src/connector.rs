use std::net::IpAddr;

use boring::ssl::{
    Ssl, SslCipher, SslContext, SslContextBuilder, SslMethod, SslMode, SslRef, SslVerifyMode,
};
use boring::x509::X509VerifyError;
use boring::x509::verify::X509CheckFlags;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::check::{self, PROBE_HOST};
use crate::codepoint::NamedGroup;
use crate::codepoint::TrustAnchorId;
use crate::configure::configure;
use crate::configure::{is_ffdhe, is_known_group, is_tls13};
use crate::error::Error;
use crate::ffi;
use crate::gap::Gap;
use crate::protocol::{Alpn, AlpsCodepoint};
use crate::roots::Roots;
use crate::spec::{Extension, ExtensionOrder, Padding, TlsSpec};
use crate::{records, resume};

/// The TLS 1.3 suites in the order BoringSSL offers them on a CPU with AES instructions, as
/// Chrome does; without them it puts `ChaCha20` first, as Chrome does too, so a spec in this order
/// keeps that choice.
const BORINGSSL_TLS13_ORDER: [u16; 3] = [0x1301, 0x1302, 0x1303];

/// A TLS client stream over `S`.
pub type TlsStream<S> = tokio_boring::SslStream<S>;

/// Opens TLS connections that send the ClientHello a [`TlsSpec`] describes.
///
/// Certificates are always verified, and host names only against the subject alternative names,
/// as browsers do. Build one per persona and reuse it: every connection shares its context, and
/// none resumes another's session unless both are opened with the same [`Tickets`](crate::Tickets).
pub struct TlsConnector {
    pub(crate) context: SslContext,
    pub(crate) spec: TlsSpec,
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
        let mut builder = SslContextBuilder::new(SslMethod::tls())?;
        builder.set_mode(SslMode::ACCEPT_MOVING_WRITE_BUFFER | SslMode::ENABLE_PARTIAL_WRITE);
        builder.set_verify(SslVerifyMode::PEER);
        let mut gaps = configure(&mut builder, spec)?;
        roots.install(&mut builder)?;
        if spec.resumption {
            resume::install(&mut builder);
        }
        if !limits_records(spec) {
            records::install(&mut builder);
        }
        let connector = Self {
            context: builder.build(),
            spec: spec.clone(),
        };
        let probe = connector.ssl(PROBE_HOST)?;
        match check::client_hello(probe) {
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
    /// [`Error::Certificate`] if verification
    /// fails, [`Error::Handshake`] for any other failure.
    pub async fn connect<S>(&self, server_name: &str, stream: S) -> Result<TlsStream<S>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        handshake(self.ssl(server_name)?, stream).await
    }

    pub(crate) fn ssl(&self, server_name: &str) -> Result<Ssl, Error> {
        let mut ssl = Ssl::new(&self.context)?;
        records::log(&mut ssl);
        let address = server_name.parse::<IpAddr>();
        if address.is_err() && self.spec.extensions.contains(&Extension::ServerName) {
            ssl.set_hostname(server_name)?;
        }
        let param = ssl.param_mut();
        param.set_hostflags(
            X509CheckFlags::NO_PARTIAL_WILDCARDS | X509CheckFlags::NEVER_CHECK_SUBJECT,
        );
        match address {
            Ok(ip) => param.set_ip(ip)?,
            Err(_) => param.set_host(server_name.strip_suffix('.').unwrap_or(server_name))?,
        }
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

/// Whether the server may ask for smaller records in return, which only BoringSSL then knows.
fn limits_records(spec: &TlsSpec) -> bool {
    let mut listed = spec.extensions.iter();
    listed.any(|extension| matches!(extension, Extension::RecordSizeLimit { .. }))
}

pub(crate) async fn handshake<S>(ssl: Ssl, stream: S) -> Result<TlsStream<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio_boring::SslStreamBuilder::new(ssl, stream)
        .connect()
        .await
        .map_err(|error| match error.ssl().map(SslRef::verify_result) {
            Some(Err(rejected)) if rejected != X509VerifyError::INVALID_CALL => {
                Error::Certificate(rejected.error_string())
            }
            _ => Error::Handshake(error.to_string()),
        })
}

/// Applies what BoringSSL takes only per connection: ALPS, `trust_anchors`, whether GREASE
/// leads `signature_algorithms`, the groups offered and given key shares, delegated credentials,
/// `record_size_limit` and ECH GREASE with its shape.
fn per_connection(ssl: &mut SslRef, extension: &Extension) -> Result<(), Error> {
    let codes = |groups: &[NamedGroup], keep: fn(NamedGroup) -> bool| -> Vec<u16> {
        let kept = groups.iter().filter(|group| keep(**group));
        kept.map(|group| group.0).collect()
    };
    match extension {
        Extension::ApplicationSettings {
            codepoint,
            protocols,
        } => {
            ffi::set_alps_use_new_codepoint(ssl, *codepoint == AlpsCodepoint::New);
            for alps in protocols {
                ffi::add_application_settings(ssl, alps.protocol.id(), &alps.settings.0)?;
            }
        }
        Extension::TrustAnchors { ids } => {
            ffi::set_requested_trust_anchors(ssl, &TrustAnchorId::wire_list(ids)?)?;
        }
        Extension::SignatureAlgorithms { grease, .. } => {
            ffi::set_grease_signature_algorithm(ssl, *grease);
        }
        Extension::SupportedGroups { groups } if groups.iter().copied().any(is_ffdhe) => {
            let offered = codes(groups, |group| is_known_group(group) || is_ffdhe(group));
            ffi::set_list(ssl, ffi::CLIENT_HELLO_GROUPS, &offered)?;
        }
        Extension::KeyShare { groups } if groups.iter().copied().any(is_known_group) => {
            ffi::set_list(ssl, ffi::KEY_SHARES, &codes(groups, is_known_group))?;
        }
        Extension::DelegatedCredentials { schemes } => {
            let schemes: Vec<u16> = schemes.iter().map(|scheme| scheme.0).collect();
            ffi::set_list(ssl, ffi::DELEGATED_CREDENTIALS, &schemes)?;
        }
        Extension::RecordSizeLimit { limit } => ffi::set_record_size_limit(ssl, *limit)?,
        Extension::EncryptedClientHello {
            payload_length,
            random_aead,
        } => {
            ssl.set_enable_ech_grease(true);
            ffi::set_ech_grease_shape(ssl, payload_length.unwrap_or_default(), *random_aead);
        }
        Extension::SupportedGroups { .. }
        | Extension::KeyShare { .. }
        | Extension::ServerName
        | Extension::ExtendedMasterSecret
        | Extension::RenegotiationInfo
        | Extension::EcPointFormats
        | Extension::SessionTicket
        | Extension::Alpn { .. }
        | Extension::StatusRequest
        | Extension::SignedCertificateTimestamp
        | Extension::PskKeyExchangeModes { .. }
        | Extension::SupportedVersions
        | Extension::CompressCertificate { .. } => {}
    }
    Ok(())
}

/// The ALPN protocol the server chose, if it chose one this crate knows.
#[must_use]
pub fn negotiated_alpn<S>(stream: &TlsStream<S>) -> Option<Alpn> {
    known_alpn(stream.ssl().selected_alpn_protocol()?)
}

pub(crate) fn known_alpn(chosen: &[u8]) -> Option<Alpn> {
    [Alpn::H2, Alpn::Http11]
        .into_iter()
        .find(|protocol| protocol.id() == chosen)
}

mod http1;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod firefox;

#[cfg(test)]
mod delegated;
