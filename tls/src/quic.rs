use boring::error::ErrorStack;
use boring::ssl::{Ssl, SslRef};
use boring::x509::X509VerifyError;

use crate::connector::{TlsConnector, known_alpn};
use crate::error::{Error, Invalid};
use crate::ffi::{self, Level, QuicEvents};
use crate::hello::ClientHello;
use crate::protocol::Alpn;

/// The TLS half of a QUIC client connection: BoringSSL's handshake, fed the peer's CRYPTO bytes
/// and handing back the bytes to send and the keys for each level (RFC 9001).
///
/// The QUIC stack owns packets, retransmission and the transport parameters' meaning; this owns
/// the ClientHello the spec describes, certificate verification and the secrets.
pub struct QuicTls {
    ssl: Ssl,
    done: bool,
}

impl TlsConnector {
    /// Starts a QUIC client handshake for `server_name` that sends `transport_parameters` (the
    /// extension's body) in its ClientHello. Call [`QuicTls::advance`] to produce the
    /// ClientHello.
    ///
    /// # Errors
    ///
    /// [`Invalid::WrongTransport`] if the spec is not a QUIC one, [`Error::Tls`] if BoringSSL
    /// refuses a setting.
    pub fn quic(&self, server_name: &str, transport_parameters: &[u8]) -> Result<QuicTls, Error> {
        if !self.spec().is_quic() {
            return Err(Invalid::WrongTransport.into());
        }
        let mut ssl = self.ssl(server_name)?;
        ffi::set_quic(&mut ssl, transport_parameters, true)?;
        Ok(QuicTls { ssl, done: false })
    }
}

impl QuicTls {
    /// Runs the handshake as far as the bytes provided allow, then processes any post-handshake
    /// message, such as a session ticket, once it is done.
    ///
    /// # Errors
    ///
    /// [`Error::Certificate`] if verification fails, [`Error::Handshake`] for any other failure.
    /// Either ends the connection; [`take_events`](Self::take_events) holds the alert to send.
    pub fn advance(&mut self) -> Result<(), Error> {
        if self.done {
            return ffi::process_quic_post_handshake(&mut self.ssl)
                .map_err(|error| failure(&self.ssl, &error));
        }
        self.done = ffi::do_handshake(&mut self.ssl).map_err(|error| failure(&self.ssl, &error))?;
        Ok(())
    }

    /// Hands BoringSSL the CRYPTO bytes the peer sent at `level`, in order and without gaps.
    ///
    /// # Errors
    ///
    /// [`Error::Handshake`] if BoringSSL refuses them: a level it has no keys for, or more than
    /// it buffers.
    pub fn provide(&mut self, level: Level, data: &[u8]) -> Result<(), Error> {
        ffi::provide_quic_data(&mut self.ssl, level, data)
            .map_err(|error| Error::Handshake(error.to_string()))
    }

    /// Takes the secrets, handshake bytes and alert BoringSSL produced since the last call.
    pub fn take_events(&mut self) -> QuicEvents {
        ffi::take_events(&mut self.ssl)
    }

    /// Whether the handshake is done: the server's Finished verified and ours produced.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        self.done
    }

    /// The server's transport parameters, empty until its `EncryptedExtensions` arrive.
    #[must_use]
    pub fn peer_transport_parameters(&self) -> &[u8] {
        ffi::peer_quic_transport_params(&self.ssl)
    }

    /// The ALPN protocol the server chose, if it chose one this crate knows.
    #[must_use]
    pub fn alpn(&self) -> Option<Alpn> {
        known_alpn(self.ssl.selected_alpn_protocol()?)
    }
}

fn failure(ssl: &SslRef, error: &ErrorStack) -> Error {
    match ssl.verify_result() {
        Err(rejected) if rejected != X509VerifyError::INVALID_CALL => {
            Error::Certificate(rejected.error_string())
        }
        _ => Error::Handshake(error.to_string()),
    }
}

/// The ClientHello a QUIC `ssl` sends: the Initial-level bytes of its first flight.
pub(crate) fn client_hello(
    mut ssl: Ssl,
    transport_parameters: &[u8],
) -> Result<ClientHello, Error> {
    ffi::set_quic(&mut ssl, transport_parameters, true)?;
    if ffi::do_handshake(&mut ssl)? {
        return Err(Error::Handshake(
            "a silent peer completed the handshake".to_owned(),
        ));
    }
    let events = ffi::take_events(&mut ssl);
    let initial = events
        .handshake
        .into_iter()
        .find_map(|(level, bytes)| (level == Level::Initial).then_some(bytes))
        .unwrap_or_default();
    ClientHello::parse(&initial)
        .map_err(|error| Error::Handshake(format!("unreadable ClientHello: {error}")))
}

#[cfg(test)]
mod tests;
