//! The capture server: reads the ClientHello before rustls does, then runs TLS and HTTP/2 to the
//! first request.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, IsCa, KeyPair,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::NoServerSessionStorage;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use twinr::tls::hello::read_client_hello;

use crate::tls::ClientHello;
use crate::{Capture, Error, http1, http2};

const DEADLINE: Duration = Duration::from_secs(15);
const DRAIN: Duration = Duration::from_secs(2);
const MAX_CONNECTIONS: usize = 16;
const TLS_HANDSHAKE: u8 = 0x16;

/// A TLS server on a local port that captures every connection.
pub struct CaptureServer {
    listener: TcpListener,
    config: Arc<ServerConfig>,
    certificate: CertificateDer<'static>,
    deadline: Duration,
    ask_client_hints: bool,
    browser: Option<String>,
}

impl CaptureServer {
    /// Binds `address` with a fresh certificate for `localhost`, issued by a fresh authority.
    ///
    /// The server speaks only TLS 1.3 with ALPN `h2` and issues no session tickets, so a browser
    /// never resumes: every ClientHello it records is a first visit, without `pre_shared_key`. A
    /// connection whose first byte does not start a TLS handshake is captured as plain `http`.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if binding fails, [`Error::Certificate`] or [`Error::Tls`] if the TLS setup
    /// fails.
    pub fn bind(address: impl ToSocketAddrs) -> Result<Self, Error> {
        let mut authority = CertificateParams::new(Vec::<String>::new())?;
        authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        authority.distinguished_name = DistinguishedName::new();
        authority
            .distinguished_name
            .push(DnType::CommonName, "twinr-capture");
        let issuer = CertifiedIssuer::self_signed(authority, KeyPair::generate()?)?;
        let leaf_key = KeyPair::generate()?;
        let mut leaf = CertificateParams::new(vec!["localhost".to_owned()])?;
        leaf.distinguished_name = DistinguishedName::new();
        leaf.distinguished_name
            .push(DnType::CommonName, "localhost");
        let leaf = leaf.signed_by(&leaf_key, &issuer)?;
        let certificate = issuer.der().clone();
        let key = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], PrivateKeyDer::Pkcs8(key))?;
        config.alpn_protocols = vec![b"h2".to_vec()];
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Self {
            listener: TcpListener::bind(address)?,
            config: Arc::new(config),
            certificate,
            deadline: DEADLINE,
            ask_client_hints: false,
            browser: None,
        })
    }

    /// Answers every request with `accept-ch` and `critical-ch` naming each user-agent client
    /// hint, so a browser repeats its navigation, on a new connection, with the hints it has.
    #[must_use]
    pub const fn ask_client_hints(mut self) -> Self {
        self.ask_client_hints = true;
        self
    }

    /// Offers ALPN `http/1.1` alone in place of `h2`, so the browser speaks HTTP/1.1 over TLS.
    #[must_use]
    pub fn http1(mut self) -> Self {
        Arc::make_mut(&mut self.config).alpn_protocols = vec![b"http/1.1".to_vec()];
        self
    }

    /// Records `browser`, the exact build as its `--version` prints it, in every capture.
    #[must_use]
    pub fn browser(mut self, browser: String) -> Self {
        self.browser = Some(browser);
        self
    }

    /// The address the server listens on.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if the socket cannot report it.
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.listener.local_addr()?)
    }

    /// The authority's certificate, in DER, for clients that should trust the server: Firefox
    /// takes no self-signed server certificate as a trust anchor.
    #[must_use]
    pub const fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    /// Accepts one connection and captures it on this thread. Once the ClientHello is read, a
    /// failed handshake or HTTP/2 exchange still returns the capture, with the reason in
    /// [`Capture::error`]. All of it must finish within 15 seconds.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if accepting fails, [`Error::Hello`] if no whole ClientHello arrives in time,
    /// [`Error::Fingerprint`] if hashing its fingerprints fails.
    pub fn capture_next(&self) -> Result<Capture, Error> {
        let (socket, _) = self.listener.accept()?;
        self.connection().capture(socket)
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
        let open = Arc::default();
        for (sequence, socket) in self.listener.incoming().enumerate() {
            let path = directory.join(format!("capture-{started}-{sequence}.json"));
            self.accept(socket?, path, &open);
        }
        Ok(())
    }

    fn accept(&self, socket: TcpStream, path: PathBuf, open: &Arc<AtomicUsize>) {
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
        let connection = self.connection();
        let spawned = thread::Builder::new().spawn(move || {
            report(&path, connection.capture(socket));
            drop(slot);
        });
        if let Err(error) = spawned {
            writeln!(io::stderr().lock(), "connection not captured: {error}").ok();
        }
    }

    fn connection(&self) -> Connection {
        Connection {
            config: Arc::clone(&self.config),
            deadline: self.deadline,
            ask_client_hints: self.ask_client_hints,
            browser: self.browser.clone(),
        }
    }
}

struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

fn slot(open: &Arc<AtomicUsize>) -> Option<Slot> {
    let below_cap = |count| (count < MAX_CONNECTIONS).then_some(count + 1);
    open.try_update(Ordering::Acquire, Ordering::Acquire, below_cap)
        .ok()?;
    Some(Slot(Arc::clone(open)))
}

#[expect(
    deprecated,
    reason = "rustls deprecates ring for lacking post-quantum key exchange, which never changes the ClientHello"
)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

struct Connection {
    config: Arc<ServerConfig>,
    deadline: Duration,
    ask_client_hints: bool,
    browser: Option<String>,
}

impl Connection {
    fn capture(self, socket: TcpStream) -> Result<Capture, Error> {
        let mut socket = Socket {
            tcp: socket,
            ends: Instant::now() + self.deadline,
            replay: VecDeque::new(),
        };
        let mut first = [0];
        socket.read_exact(&mut first)?;
        socket.replay.extend(first);
        if first != [TLS_HANDSHAKE] {
            let mut requests = Vec::new();
            let outcome = http1::exchange(&mut socket, &mut requests);
            let mut capture = Capture::plain(requests, outcome.err().as_ref());
            capture.browser = self.browser;
            return Ok(capture);
        }
        let records = read_client_hello(&mut socket)?;
        let hello = ClientHello::parse(&records.message)?;
        socket.replay.extend(&records.bytes);
        let (mut http2, mut http1) = (None, None);
        let outcome = self.respond(socket, &mut http2, &mut http1);
        let mut capture = Capture::new(&records, &hello, http2, outcome.err())?;
        capture.browser = self.browser;
        capture.http1 = http1;
        Ok(capture)
    }

    fn respond(
        &self,
        socket: Socket,
        http2: &mut Option<Vec<u8>>,
        http1: &mut Option<Vec<http1::Http1Request>>,
    ) -> Result<(), Error> {
        let connection = ServerConnection::new(Arc::clone(&self.config))?;
        let mut stream = StreamOwned::new(connection, socket);
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock)?;
        }
        if stream.conn.alpn_protocol() == Some(b"h2".as_slice()) {
            let (raw, outcome) = http2::exchange(&mut stream, self.ask_client_hints);
            *http2 = Some(raw);
            outcome?;
        } else if stream.conn.alpn_protocol() == Some(b"http/1.1".as_slice()) {
            let outcome = http1::exchange(&mut stream, http1.get_or_insert_default());
            outcome?;
        }
        stream.conn.send_close_notify();
        if stream.flush().is_ok() {
            drain(&mut stream);
        }
        Ok(())
    }
}

fn drain(stream: &mut StreamOwned<ServerConnection, Socket>) {
    stream.sock.ends = Instant::now() + DRAIN;
    let mut buffer = [0; 4096];
    while matches!(stream.read(&mut buffer), Ok(1..)) {}
}

fn report(path: &Path, result: Result<Capture, Error>) {
    match result.and_then(|capture| {
        fs::write(path, capture.to_json()?)?;
        Ok(capture)
    }) {
        Ok(capture) => {
            let fingerprints = capture.fingerprints.as_ref();
            writeln!(
                io::stdout().lock(),
                "{} ja4={} akamai={} path={} error={}",
                path.display(),
                fingerprints.map_or("-", |seen| &seen.ja4),
                fingerprints
                    .and_then(|seen| seen.akamai.as_deref())
                    .unwrap_or("-"),
                capture.header(":path").unwrap_or("-"),
                capture.error.as_deref().unwrap_or("-"),
            )
        }
        Err(error) => writeln!(io::stderr().lock(), "connection not captured: {error}"),
    }
    .ok();
}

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
