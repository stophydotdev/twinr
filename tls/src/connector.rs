//! [`TlsConnector`]: dials TLS over any tokio stream with the ClientHello a [`TlsSpec`] describes.

use boring::ssl::{Ssl, SslConnector, SslMethod, SslRef};
use boring::x509::X509VerifyError;
use boring::x509::verify::X509CheckFlags;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::check::{self, PROBE_HOST};
use crate::configure::{PerConnection, configure};
use crate::error::Error;
use crate::gap::Gap;
use crate::probe;
use crate::protocol::Alpn;
use crate::roots::Roots;
use crate::spec::TlsSpec;

/// A TLS client stream over `S`.
pub type TlsStream<S> = tokio_boring::SslStream<S>;

/// Opens TLS connections that send the ClientHello a [`TlsSpec`] describes.
///
/// Certificates are always verified, and host names only against the subject alternative names,
/// as browsers do. Build one per persona and reuse it: the BoringSSL context it holds is shared
/// by every connection.
pub struct TlsConnector {
    connector: SslConnector,
    per_connection: PerConnection,
}

impl TlsConnector {
    /// Builds a connector for `spec` that trusts `roots`.
    ///
    /// It proves its own ClientHello: it runs the first flight of a handshake in memory and
    /// compares the ClientHello field by field with `spec`, apart from what varies per connection.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the spec contradicts itself, [`Error::Unsupported`] with every gap if
    /// stock BoringSSL sends a different ClientHello or none at all, as for a TLS 1.0 only spec
    /// whose suites all need TLS 1.2 ([`Gap::NoClientHello`]), [`Error::NoRoots`] if `roots` hold
    /// no certificate, [`Error::Tls`] if BoringSSL refuses a setting.
    pub fn new(spec: &TlsSpec, roots: &Roots) -> Result<Self, Error> {
        let mut builder = SslConnector::builder(SslMethod::tls())?;
        let (per_connection, mut gaps) = configure(&mut builder, spec)?;
        roots.install(&mut builder)?;
        let connector = Self {
            connector: builder.build(),
            per_connection,
        };
        match connector.ssl(PROBE_HOST).and_then(probe::client_hello) {
            Ok(hello) => check::compare(spec, &hello, &mut gaps),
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
    /// `server_name` and it is a DNS name. An IP address goes out without SNI, as browsers send
    /// it, because RFC 6066 allows only host names there.
    ///
    /// # Errors
    ///
    /// [`Error::Certificate`] if verification fails, [`Error::Handshake`] for any other failure,
    /// such as the peer closing the connection.
    pub async fn connect<S>(&self, server_name: &str, stream: S) -> Result<TlsStream<S>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let ssl = self.ssl(server_name)?;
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

    /// An `SSL` for one handshake with `server_name`, set up the way every connection is.
    fn ssl(&self, server_name: &str) -> Result<Ssl, Error> {
        let mut config = self.connector.configure()?;
        config.set_use_server_name_indication(self.per_connection.server_name_indication);
        config.set_enable_ech_grease(self.per_connection.ech_grease);
        let mut ssl = config.into_ssl(server_name)?;
        ssl.param_mut().set_hostflags(
            X509CheckFlags::NO_PARTIAL_WILDCARDS | X509CheckFlags::NEVER_CHECK_SUBJECT,
        );
        Ok(ssl)
    }
}

/// The ALPN protocol the server chose, if it chose one this crate knows.
#[must_use]
pub fn negotiated_alpn<S>(stream: &TlsStream<S>) -> Option<Alpn> {
    stream
        .ssl()
        .selected_alpn_protocol()
        .and_then(Alpn::from_id)
}

#[cfg(test)]
pub(crate) mod tests;
