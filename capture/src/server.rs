//! The capture server: reads the ClientHello before rustls does, then runs TLS and HTTP/2 to the first request.

use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::NoServerSessionStorage;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::http2;
use crate::tls::{ClientHello, read_client_hello};
use crate::{Capture, Error};

mod deadline;
#[cfg(test)]
mod tests;

use self::deadline::Deadline;

/// How long a connection has to finish its handshake and send its first request, in all.
const CONNECTION_DEADLINE: Duration = Duration::from_secs(15);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// The most connections [`CaptureServer::serve`] captures at once. A browser opens a few; the
/// rest are closed unread.
const MAX_CONNECTIONS: usize = 16;

/// A TLS server on a local port that captures every connection.
pub struct CaptureServer {
    listener: TcpListener,
    config: Arc<ServerConfig>,
    certificate: CertificateDer<'static>,
}

impl CaptureServer {
    /// Binds `address` with a fresh self-signed certificate for `localhost`.
    ///
    /// The server speaks only TLS 1.3 with ALPN `h2` and issues no session tickets, so a browser never
    /// resumes: every ClientHello it records is a first visit, without `pre_shared_key`.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if binding fails, [`Error::Certificate`] or [`Error::Tls`] if the TLS setup fails.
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

    /// Accepts one connection and captures it on this thread.
    ///
    /// # Errors
    ///
    /// Whatever [`capture`] returns.
    pub fn capture_next(&self) -> Result<Capture, Error> {
        let (socket, _) = self.listener.accept()?;
        capture(socket, Arc::clone(&self.config))
    }

    /// Captures every connection on its own thread until accepting fails, writing each to
    /// `directory` as `capture-<start ms>-<n>.json` and printing one line per connection. At most
    /// [`MAX_CONNECTIONS`] are captured at once; any more are closed unread.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if `directory` cannot be created or accepting fails.
    pub fn serve(&self, directory: &Path) -> Result<(), Error> {
        fs::create_dir_all(directory)?;
        let started = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_millis());
        let open = Arc::new(AtomicUsize::new(0));
        for (sequence, connection) in self.listener.incoming().enumerate() {
            let path = directory.join(format!("capture-{started}-{sequence}.json"));
            accept(connection?, Arc::clone(&self.config), path, &open);
        }
        Ok(())
    }
}

/// Captures `socket` on its own thread into `path` while fewer than [`MAX_CONNECTIONS`] are
/// `open`, and closes it unread otherwise.
fn accept(socket: TcpStream, config: Arc<ServerConfig>, path: PathBuf, open: &Arc<AtomicUsize>) {
    let Some(slot) = Slot::take(open) else {
        let busy = format!("{MAX_CONNECTIONS} connections already open");
        writeln!(
            io::stderr().lock(),
            "{} not captured: {busy}",
            path.display()
        )
        .ok();
        return;
    };
    let spawned = thread::Builder::new().spawn(move || {
        report(&path, capture(socket, config));
        drop(slot);
    });
    if let Err(error) = spawned {
        writeln!(io::stderr().lock(), "connection not captured: {error}").ok();
    }
}

/// One of the [`MAX_CONNECTIONS`] connections captured at once, given back when dropped.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(open: &Arc<AtomicUsize>) -> Option<Self> {
        open.try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            (count < MAX_CONNECTIONS).then_some(count + 1)
        })
        .ok()?;
        Some(Self(Arc::clone(open)))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The ring crypto provider. Without post-quantum key exchange the server picks X25519 instead of
/// `X25519MLKEM768`, which changes nothing the client sends first.
#[expect(
    deprecated,
    reason = "rustls deprecates ring for lacking post-quantum key exchange, which never changes the ClientHello"
)]
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Captures one connection: reads the ClientHello records off `socket`, replays them into rustls,
/// completes the handshake, and runs HTTP/2 to the first request when the client negotiated h2.
///
/// Once the ClientHello is read, a failed handshake or HTTP/2 exchange still returns the capture,
/// with what arrived and the reason in [`Capture::error`]. All of it must finish within 15 seconds
/// of the call, so a client that sends a byte at a time cannot hold the connection.
///
/// # Errors
///
/// [`Error::Hello`] if no whole ClientHello arrives in time.
pub fn capture(socket: TcpStream, config: Arc<ServerConfig>) -> Result<Capture, Error> {
    capture_within(socket, config, CONNECTION_DEADLINE)
}

fn capture_within(
    socket: TcpStream,
    config: Arc<ServerConfig>,
    limit: Duration,
) -> Result<Capture, Error> {
    let mut socket = Deadline::new(socket, limit);
    let records = read_client_hello(&mut socket)?;
    let hello = ClientHello::parse(&records.message)?;
    let replay = Replay {
        prefix: Cursor::new(records.bytes.clone()),
        socket,
    };
    let mut http2 = None;
    let outcome = respond(replay, config, &mut http2);
    Ok(Capture::new(&records, &hello, http2, outcome.err()))
}

/// Completes the handshake and, when the client negotiated h2, runs HTTP/2 to the first request,
/// keeping the client's HTTP/2 bytes in `http2`.
fn respond(
    replay: Replay,
    config: Arc<ServerConfig>,
    http2: &mut Option<Vec<u8>>,
) -> Result<(), Error> {
    let mut stream = StreamOwned::new(ServerConnection::new(config)?, replay);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    if stream.conn.alpn_protocol() == Some(b"h2".as_slice()) {
        let (raw, outcome) = http2::exchange(&mut stream);
        *http2 = Some(raw);
        outcome?;
    }
    close(&mut stream);
    Ok(())
}

/// Sends `close_notify`, then reads until the client closes, for at most [`DRAIN_TIMEOUT`], so it
/// receives the response before the socket shuts.
fn close(stream: &mut StreamOwned<ServerConnection, Replay>) {
    stream.conn.send_close_notify();
    if stream.flush().is_err() {
        return;
    }
    stream.sock.socket.restart(DRAIN_TIMEOUT);
    let mut buffer = [0; 4096];
    while matches!(stream.read(&mut buffer), Ok(1..)) {}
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

/// The socket with the ClientHello bytes the capture already read put back in front, so rustls reads them first.
struct Replay {
    prefix: Cursor<Vec<u8>>,
    socket: Deadline,
}

impl Read for Replay {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.prefix.read(buffer)? {
            0 => self.socket.read(buffer),
            count => Ok(count),
        }
    }
}

impl Write for Replay {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
