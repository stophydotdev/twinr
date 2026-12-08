//! [`TlsConnector`]: dials TLS over any tokio stream with the ClientHello a [`TlsSpec`] describes.

use boring::ssl::{SslConnector, SslMethod};
use boring::x509::X509;
use boring::x509::store::{X509Store, X509StoreBuilder};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::configure::{PerConnection, configure};
use crate::error::Error;
use crate::protocol::Alpn;
use crate::spec::TlsSpec;

/// A TLS client stream over `S`.
pub type TlsStream<S> = tokio_boring::SslStream<S>;

/// The certificates a connector trusts as roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Roots {
    /// BoringSSL's default verify paths: `SSL_CERT_FILE` and `SSL_CERT_DIR`, else `/etc/ssl`.
    System,
    /// Only the certificates in this PEM bundle.
    Pem(Vec<u8>),
}

/// Opens TLS connections that send the ClientHello a [`TlsSpec`] describes.
///
/// Certificates and host names are always verified. Build one per persona and reuse it: the
/// BoringSSL context it holds is shared by every connection.
pub struct TlsConnector {
    connector: SslConnector,
    per_connection: PerConnection,
}

impl TlsConnector {
    /// Builds a connector for `spec` that trusts `roots`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] if the spec contradicts itself, [`Error::Unsupported`] with every gap if
    /// stock BoringSSL would send a different ClientHello, [`Error::NoRoots`] if a PEM bundle holds
    /// no certificate.
    pub fn new(spec: &TlsSpec, roots: &Roots) -> Result<Self, Error> {
        let mut builder = SslConnector::builder(SslMethod::tls())?;
        if let Roots::Pem(pem) = roots {
            builder.set_cert_store(trust_store(pem)?);
        }
        let per_connection = configure(&mut builder, spec)?;
        Ok(Self {
            connector: builder.build(),
            per_connection,
        })
    }

    /// Runs the TLS handshake for `server_name` over `stream`.
    ///
    /// `server_name` is verified against the certificate, and sent as SNI when the spec lists
    /// `server_name` and it is a DNS name rather than an IP address.
    ///
    /// # Errors
    ///
    /// [`Error::Certificate`] if verification fails, [`Error::Handshake`] for any other failure.
    pub async fn connect<S>(&self, server_name: &str, stream: S) -> Result<TlsStream<S>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut config = self.connector.configure()?;
        config.set_use_server_name_indication(self.per_connection.server_name_indication);
        config.set_enable_ech_grease(self.per_connection.ech_grease);
        tokio_boring::connect(config, server_name, stream)
            .await
            .map_err(
                |error| match error.ssl().map(boring::ssl::SslRef::verify_result) {
                    Some(Err(rejected)) => Error::Certificate(rejected.error_string()),
                    _ => Error::Handshake(error.to_string()),
                },
            )
    }
}

fn trust_store(pem: &[u8]) -> Result<X509Store, Error> {
    let certificates = X509::stack_from_pem(pem)?;
    if certificates.is_empty() {
        return Err(Error::NoRoots);
    }
    let mut store = X509StoreBuilder::new()?;
    for certificate in certificates {
        store.add_cert(certificate)?;
    }
    Ok(store.build())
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
mod tests;
