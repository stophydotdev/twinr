use tokio::io::{AsyncRead, AsyncWrite};

use super::{TlsConnector, TlsStream, handshake};
use crate::error::Error;
use crate::spec::Extension;

const HTTP1_ALONE: &[u8] = b"\x08http/1.1";

impl TlsConnector {
    /// Runs the TLS handshake as [`connect`](Self::connect) does, but offers HTTP/1.1 alone, as
    /// browsers do on a WebSocket's connection: ALPN names no other protocol, and ALPS, which has
    /// settings only for HTTP/2, is left out.
    ///
    /// # Errors
    ///
    /// As [`connect`](Self::connect) fails.
    pub async fn connect_http1<S>(
        &self,
        server_name: &str,
        stream: S,
    ) -> Result<TlsStream<S>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut spec = self.spec.clone();
        let is_alps =
            |extension: &Extension| matches!(extension, Extension::ApplicationSettings { .. });
        spec.extensions.retain(|extension| !is_alps(extension));
        let context = self.context.clone();
        let mut ssl = Self { context, spec }.ssl(server_name)?;
        ssl.set_alpn_protos(HTTP1_ALONE)?;
        handshake(ssl, stream).await
    }
}
