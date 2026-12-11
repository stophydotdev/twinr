//! An HTTP/3 client connection shaped like `twinr-h2`'s: a cheap handle that sends requests,
//! and a driver future that owns the socket.

mod driver;
mod error;
mod exchange;
mod peer;
mod session;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use twinr_h2::Request;
use twinr_tls::TlsConnector;

pub use driver::Driver;
pub use error::Error;
pub use exchange::Response;

use session::Queued;

use crate::spec::{H3Spec, QuicSpec};

/// What a connection is made of: the TLS connector for the QUIC ClientHello and the persona's
/// QUIC and HTTP/3 specs.
#[derive(Clone, Copy)]
pub struct Persona<'a> {
    /// A connector built from a QUIC TLS spec.
    pub tls: &'a TlsConnector,
    /// The QUIC first flight and transport parameters.
    pub quic: &'a QuicSpec,
    /// The HTTP/3 settings and request encoding.
    pub h3: &'a H3Spec,
}

/// Connects `socket`, already connected to the server's address, to `host` over QUIC and runs
/// the handshake for at most `timeout`. Spawn the returned [`Driver`]: nothing moves until it
/// runs, and the connection ends when it stops.
///
/// # Errors
///
/// [`Error::Timeout`] if the handshake did not finish, [`Error::NotH3`] if the server chose
/// another protocol, and otherwise what failed: the socket, TLS or QUIC.
pub async fn connect(
    socket: UdpSocket,
    host: &str,
    persona: Persona<'_>,
    timeout: Duration,
) -> Result<(H3Client, Driver), Error> {
    let (commands, receiver) = mpsc::unbounded_channel();
    let mut driver = Driver::start(socket, host, persona, receiver)?;
    let open = Arc::clone(&driver.session.open);
    tokio::time::timeout(timeout, driver.handshake())
        .await
        .map_err(|_| Error::Timeout)??;
    Ok((H3Client { commands, open }, driver))
}

/// A handle to one HTTP/3 connection. Clone it freely and share it across threads.
#[derive(Clone, Debug)]
pub struct H3Client {
    commands: mpsc::UnboundedSender<Queued>,
    open: Arc<AtomicBool>,
}

impl H3Client {
    /// Sends `request` and waits for the whole response, its body at most `limit` bytes.
    /// Requests beyond the server's stream limit wait for a stream. Dropping the future cancels
    /// the request: its stream is reset with `H3_REQUEST_CANCELLED`.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] when the connection takes no new requests, [`Error::BodyTooLarge`]
    /// past `limit`, and otherwise what ended the stream or the connection.
    pub async fn send(&self, request: Request, limit: usize) -> Result<Response, Error> {
        let (respond, response) = oneshot::channel();
        let queued = Queued {
            request,
            limit,
            respond,
        };
        self.commands.send(queued).map_err(|_| Error::Refused)?;
        response.await.map_err(|_| Error::Refused)?
    }

    /// Whether the connection still takes new requests: false once the server sent GOAWAY,
    /// the connection ended or the driver stopped.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::Relaxed) && !self.commands.is_closed()
    }
}
