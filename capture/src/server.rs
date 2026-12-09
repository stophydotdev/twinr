//! The capture server: reads the ClientHello before rustls does, then runs TLS and HTTP/2 to the
//! first request.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::NoServerSessionStorage;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use twinr_tls::hello::read_client_hello;

use crate::tls::ClientHello;
use crate::{Capture, Error, http2};

/// How long a connection has to finish its handshake and send its first request, in all.
const DEADLINE: Duration = Duration::from_secs(15);
/// How long the server reads after `close_notify`, so the client receives the response.
const DRAIN: Duration = Duration::from_secs(2);
/// The most connections [`CaptureServer::serve`] captures at once. A browser opens a few.
const MAX_CONNECTIONS: usize = 16;

/// A TLS server on a local port that captures every connection.
pub struct CaptureServer {
    listener: TcpListener,
    config: Arc<ServerConfig>,
    certificate: CertificateDer<'static>,
    deadline: Duration,
}

impl CaptureServer {
    /// Binds `address` with a fresh self-signed certificate for `localhost`.
    ///
    /// The server speaks only TLS 1.3 with ALPN `h2` and issues no session tickets, so a browser
    /// never resumes: every ClientHello it records is a first visit, without `pre_shared_key`.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if binding fails, [`Error::Certificate`] or [`Error::Tls`] if the TLS setup
    /// fails.
    pub fn bind(address: impl ToSocketAddrs) -> Result<Self, Error> {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let certificate = certified.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], PrivateKeyDer::Pkcs8(key))?;
        config.alpn_protocols = vec![b"h2".to_vec()];
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Self {
            listener: TcpListener::bind(address)?,
            config: Arc::new(config),
            certificate,
            deadline: DEADLINE,
        })
    }

    /// The address the server listens on.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if the socket cannot report it.
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.listener.local_addr()?)
    }

    /// The self-signed certificate, in DER, for clients that should trust it.
    #[must_use]
    pub const fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    /// Accepts one connection and captures it on this thread. Once the ClientHello is read, a
    /// failed handshake or HTTP/2 exchange still returns the capture, with the reason in
    /// [`Capture::error`]. All of it must finish within 15 seconds, so a client that sends a byte
    /// at a time cannot hold the connection.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if accepting fails, [`Error::Hello`] if no whole ClientHello arrives in time.
    pub fn capture_next(&self) -> Result<Capture, Error> {
        let (socket, _) = self.listener.accept()?;
        capture(socket, Arc::clone(&self.config), self.deadline)
    }

    /// Captures every connection on its own thread until accepting fails, writing each to
    /// `directory` as `capture-<start ms>-<n>.json` and printing one line per connection. Past
    /// [`MAX_CONNECTIONS`] at once, a connection is closed unread.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if `directory` cannot be created or accepting fails.
    pub fn serve(&self, directory: &Path) -> Result<(), Error> {
        fs::create_dir_all(directory)?;
        let started = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_millis());
        let open = Arc::new(());
        for (sequence, socket) in self.listener.incoming().enumerate() {
            let path = directory.join(format!("capture-{started}-{sequence}.json"));
            self.accept(socket?, path, &open);
        }
        Ok(())
    }

    fn accept(&self, socket: TcpStream, path: PathBuf, open: &Arc<()>) {
        let Some(slot) = slot(open) else {
            let busy = format!("{MAX_CONNECTIONS} connections already open");
            writeln!(
                io::stderr().lock(),
                "{} not captured: {busy}",
                path.display()
            )
            .ok();
            return;
        };
        let (config, deadline) = (Arc::clone(&self.config), self.deadline);
        let spawned = thread::Builder::new().spawn(move || {
            report(&path, capture(socket, config, deadline));
            drop(slot);
        });
        if let Err(error) = spawned {
            writeln!(io::stderr().lock(), "connection not captured: {error}").ok();
        }
    }
}

/// A token each running capture holds, or `None` while [`MAX_CONNECTIONS`] hold one. Only the
/// accepting thread takes tokens, so the count cannot pass the cap between check and take.
fn slot(open: &Arc<()>) -> Option<Arc<()>> {
    (Arc::strong_count(open) <= MAX_CONNECTIONS).then(|| Arc::clone(open))
}

#[expect(
    deprecated,
    reason = "rustls deprecates ring for lacking post-quantum key exchange, which never changes the ClientHello"
)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn capture(
    socket: TcpStream,
    config: Arc<ServerConfig>,
    deadline: Duration,
) -> Result<Capture, Error> {
    let mut socket = Socket {
        tcp: socket,
        ends: Instant::now() + deadline,
        replay: VecDeque::new(),
    };
    let records = read_client_hello(&mut socket)?;
    let hello = ClientHello::parse(&records.message)?;
    socket.replay.extend(&records.bytes);
    let mut http2 = None;
    let outcome = respond(socket, config, &mut http2);
    Ok(Capture::new(&records, &hello, http2, outcome.err()))
}

fn respond(
    socket: Socket,
    config: Arc<ServerConfig>,
    http2: &mut Option<Vec<u8>>,
) -> Result<(), Error> {
    let mut stream = StreamOwned::new(ServerConnection::new(config)?, socket);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    if stream.conn.alpn_protocol() == Some(b"h2".as_slice()) {
        let (raw, outcome) = http2::exchange(&mut stream);
        *http2 = Some(raw);
        outcome?;
    }
    stream.conn.send_close_notify();
    if stream.flush().is_ok() {
        stream.sock.ends = Instant::now() + DRAIN;
        let mut buffer = [0; 4096];
        while matches!(stream.read(&mut buffer), Ok(1..)) {}
    }
    Ok(())
}

fn report(path: &Path, result: Result<Capture, Error>) {
    match result.and_then(|capture| {
        fs::write(path, capture.to_json()?)?;
        Ok(capture)
    }) {
        Ok(capture) => writeln!(
            io::stdout().lock(),
            "{} ja4={} akamai={} path={} error={}",
            path.display(),
            capture.fingerprints.ja4,
            capture.fingerprints.akamai.as_deref().unwrap_or("-"),
            capture.header(":path").unwrap_or("-"),
            capture.error.as_deref().unwrap_or("-"),
        ),
        Err(error) => writeln!(io::stderr().lock(), "connection not captured: {error}"),
    }
    .ok();
}

/// The client's socket, with the ClientHello bytes the capture already read put back in front
/// for rustls, and every read ending by one deadline. A timeout per read cannot do that: a client
/// that sends a byte before each timeout never trips it.
struct Socket {
    tcp: TcpStream,
    ends: Instant,
    replay: VecDeque<u8>,
}

impl Read for Socket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.replay.is_empty() {
            return self.replay.read(buffer);
        }
        let left = self.ends.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.tcp.set_read_timeout(Some(left))?;
        self.tcp.read(buffer)
    }
}

impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.tcp.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

#[cfg(test)]
mod tests;
