//! An HTTP/3 client connection shaped like `twinr-h2`'s: a cheap handle that sends requests,
//! and a driver future that owns the socket.

mod error;
mod exchange;
mod peer;
mod session;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use twinr_h2::Request;
use twinr_tls::TlsConnector;

pub use error::Error;
pub use exchange::Response;

use session::{Queued, Session};

use crate::quic::{Connection, Dial};
use crate::random::SystemRandom;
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

/// The largest datagram read; QUIC datagrams are at most 65,527 bytes.
const RECEIVE_BUFFER: usize = 65_536;

/// Runs one connection: reads datagrams, sends what the connection produces, fires its timers
/// and takes in requests. Spawn [`run`](Self::run); it finishes when the connection ends.
pub struct Driver {
    socket: UdpSocket,
    session: Session,
    commands: mpsc::UnboundedReceiver<Queued>,
    first_flight: Vec<Vec<u8>>,
}

impl std::fmt::Debug for Driver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Driver")
    }
}

impl Driver {
    fn start(
        socket: UdpSocket,
        host: &str,
        persona: Persona<'_>,
        commands: mpsc::UnboundedReceiver<Queued>,
    ) -> Result<Self, Error> {
        let dial = Dial {
            tls: persona.tls,
            spec: persona.quic,
            host,
            ipv6: socket.peer_addr().is_ok_and(|address| address.is_ipv6()),
        };
        let started = Connection::connect(dial, &mut SystemRandom, Instant::now());
        let (conn, first_flight) = started.map_err(Error::Connection)?;
        Ok(Self {
            socket,
            session: Session::new(conn, persona.h3),
            commands,
            first_flight,
        })
    }

    /// Runs until the handshake is done and the control stream is open.
    async fn handshake(&mut self) -> Result<(), Error> {
        let mut buffer = vec![0; RECEIVE_BUFFER];
        while !self.session.is_connected() {
            self.handshake_failure()?;
            self.turn(&mut buffer, false).await?;
        }
        self.flush().await
    }

    /// Why the handshake ended without a connection, if it did.
    fn handshake_failure(&self) -> Result<(), Error> {
        let Some(error) = self.session.conn.error() else {
            return Ok(());
        };
        if self.session.conn.alpn_chosen_other() {
            return Err(Error::NotH3);
        }
        Err(Error::Connection(error.clone()))
    }

    /// One round: send what is due, then wait for a datagram, a request or a timer.
    async fn turn(&mut self, buffer: &mut [u8], take_commands: bool) -> Result<(), Error> {
        self.flush().await?;
        let deadline = self
            .session
            .conn
            .timeout()
            .map(tokio::time::Instant::from_std);
        let sleep = async {
            match deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            received = self.socket.recv(buffer) => {
                let len = received?;
                if let Some(datagram) = buffer.get_mut(..len) {
                    self.session.conn.receive(Instant::now(), datagram);
                }
            }
            command = self.commands.recv(), if take_commands => match command {
                Some(queued) => self.session.submit(queued),
                None if self.session.is_idle() => self.session.shut_down(),
                None => {}
            },
            () = sleep => self.session.conn.on_timeout(Instant::now()),
        }
        self.session.process();
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), Error> {
        for datagram in std::mem::take(&mut self.first_flight) {
            self.socket.send(&datagram).await?;
        }
        while let Some(datagram) = self.session.conn.transmit(Instant::now()) {
            self.socket.send(&datagram).await?;
        }
        Ok(())
    }

    /// Runs the connection until it ends. Spawn it.
    pub async fn run(mut self) {
        let mut buffer = vec![0; RECEIVE_BUFFER];
        if let Err(error) = self.serve(&mut buffer).await {
            self.session.fail_all(&error);
            return;
        }
        self.flush().await.ok();
        if let Some(error) = self.session.conn.error().cloned() {
            self.session.fail_all(&Error::Connection(error));
        }
    }

    async fn serve(&mut self, buffer: &mut [u8]) -> Result<(), Error> {
        while !self.session.conn.is_closed() {
            self.turn(buffer, !self.commands.is_closed()).await?;
            self.shut_down_when_done();
        }
        Ok(())
    }

    /// Closes the connection once every handle is gone and nothing is left to answer.
    fn shut_down_when_done(&mut self) {
        if self.commands.is_closed() && self.session.is_idle() {
            self.session.shut_down();
        }
    }
}
