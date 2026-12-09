//! An in-process HTTPS server: BoringSSL with a fresh certificate for `localhost`, and the `h2`
//! crate, answering each request with a handler.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use boring::pkey::PKey;
use boring::ssl::{AlpnError, SslAcceptor, SslMethod, select_next_proto};
use boring::x509::X509;
use bytes::Bytes;
use h2::RecvStream;
use h2::server::SendResponse;
use tokio::net::{TcpListener, TcpStream};
use twinr_tls::Roots;

pub(crate) const H2: &[u8] = b"\x02h2";
pub(crate) const HTTP11: &[u8] = b"\x08http/1.1";

/// What the server saw of one request.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Seen {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(sent, _)| sent == name)
            .map(|(_, value)| value.as_str())
    }

    /// Every `cookie` field joined, as HTTP/2 splits the header into crumbs; `-` for none.
    pub(crate) fn cookies(&self) -> String {
        let crumbs: Vec<&str> = self
            .headers
            .iter()
            .filter(|(name, _)| name == "cookie")
            .map(|(_, value)| value.as_str())
            .collect();
        if crumbs.is_empty() {
            "-".to_owned()
        } else {
            crumbs.join("; ")
        }
    }

    /// The names of the headers sent, in order, that start with `prefix`.
    pub(crate) fn names(&self, prefix: &str) -> Vec<&str> {
        self.headers
            .iter()
            .map(|(name, _)| name.as_str())
            .filter(|name| name.starts_with(prefix))
            .collect()
    }
}

/// Every request a recording handler saw, in order.
pub(crate) type Log = Arc<Mutex<Vec<Seen>>>;

/// A handler that keeps every request in a [`Log`] and answers it with `route`.
pub(crate) fn recording(
    route: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
) -> (Log, impl Fn(Seen) -> Reply + Send + Sync + 'static) {
    let log = Log::default();
    let kept = Arc::clone(&log);
    let handler = move |seen: Seen| {
        let reply = route(&seen);
        kept.lock().unwrap().push(seen);
        reply
    };
    (log, handler)
}

/// What the server answers.
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(&'static str, String)>,
    pub(crate) body: Vec<u8>,
    pub(crate) then: Then,
}

/// How the server answers a request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Then {
    /// With the reply.
    Answer,
    /// With `RST_STREAM` `REFUSED_STREAM`, unprocessed.
    Refuse,
    /// With the reply's head, then never a byte of its body.
    Stall,
}

impl Reply {
    pub(crate) fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: body.into(),
            then: Then::Answer,
        }
    }

    pub(crate) fn then(mut self, then: Then) -> Self {
        self.then = then;
        self
    }

    pub(crate) fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    /// A redirect to `location`.
    pub(crate) fn redirect(status: u16, location: impl Into<String>) -> Self {
        Self {
            status,
            ..Self::ok("")
        }
        .with("location", location)
    }
}

pub(crate) struct Server {
    pub(crate) port: u16,
    pub(crate) roots: Roots,
    connections: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
}

/// How the server behaves on top of answering requests.
#[derive(Clone, Copy)]
pub(crate) struct Options {
    /// The ALPN protocol list it picks from.
    pub(crate) alpn: &'static [u8],
    /// Sends GOAWAY after this many requests on a connection.
    pub(crate) requests_per_connection: Option<usize>,
    /// Drops a connection, without a word, when its request with this number arrives.
    pub(crate) abort_at: Option<usize>,
    /// Holds its first TCP connection open without ever speaking TLS.
    pub(crate) silent_first: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            alpn: H2,
            requests_per_connection: None,
            abort_at: None,
            silent_first: false,
        }
    }
}

type Handler = Arc<dyn Fn(Seen) -> Reply + Send + Sync>;

impl Server {
    pub(crate) async fn start(handler: impl Fn(Seen) -> Reply + Send + Sync + 'static) -> Self {
        Self::start_with(Options::default(), handler).await
    }

    pub(crate) async fn start_with(
        options: Options,
        handler: impl Fn(Seen) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let (roots, acceptor) = acceptor(options.alpn);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let open = Arc::new(AtomicUsize::new(0));
        let handler: Handler = Arc::new(handler);
        let accepting = Arc::new(Accepting {
            acceptor,
            handler,
            connections: Arc::clone(&connections),
            open: Arc::clone(&open),
            options,
        });
        tokio::spawn(accept(listener, accepting));
        Self {
            port,
            roots,
            connections,
            open,
        }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    /// Connections accepted so far.
    pub(crate) fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Connections still being served.
    pub(crate) fn open(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }
}

/// One certificate for `localhost` and its key, both DER, shared by every server so that any
/// server's roots trust them all.
static CERTIFIED: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();

fn acceptor(alpn: &'static [u8]) -> (Roots, Arc<SslAcceptor>) {
    let (certificate, key) = CERTIFIED.get_or_init(|| {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        (
            certified.cert.der().to_vec(),
            certified.signing_key.serialize_der(),
        )
    });
    let certificate = X509::from_der(certificate).unwrap();
    let key = PKey::private_key_from_pkcs8(key).unwrap();
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    builder.set_certificate(&certificate).unwrap();
    builder.set_private_key(&key).unwrap();
    builder.set_alpn_select_callback(move |_, offered| {
        select_next_proto(alpn, offered).ok_or(AlpnError::NOACK)
    });
    let roots = Roots::Pem(certificate.to_pem().unwrap());
    (roots, Arc::new(builder.build()))
}

/// What every connection the listener accepts shares.
struct Accepting {
    acceptor: Arc<SslAcceptor>,
    handler: Handler,
    connections: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
    options: Options,
}

async fn accept(listener: TcpListener, accepting: Arc<Accepting>) {
    let mut silent = Vec::new();
    loop {
        let (tcp, _) = listener.accept().await.unwrap();
        let count = accepting.connections.fetch_add(1, Ordering::SeqCst);
        if accepting.options.silent_first && count == 0 {
            silent.push(tcp);
            continue;
        }
        accepting.open.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(serve(tcp, Arc::clone(&accepting)));
    }
}

/// Counts a connection as closed when its task ends.
struct Served(Arc<Accepting>);

impl Drop for Served {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn serve(tcp: TcpStream, shared: Arc<Accepting>) {
    let served = Served(shared);
    let accepting = &served.0;
    let Ok(tls) = tokio_boring::accept(&accepting.acceptor, tcp).await else {
        return;
    };
    if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
        return;
    }
    let mut connection = h2::server::handshake(tls).await.unwrap();
    let mut requests = 0;
    while let Some(Ok((request, respond))) = connection.accept().await {
        requests += 1;
        if accepting.options.abort_at == Some(requests) {
            return;
        }
        tokio::spawn(answer(request, respond, Arc::clone(&accepting.handler)));
        if accepting.options.requests_per_connection == Some(requests) {
            connection.graceful_shutdown();
        }
    }
}

async fn answer(
    request: http::Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    handler: Handler,
) {
    let (parts, mut body) = request.into_parts();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        bytes.extend_from_slice(&chunk);
    }
    let seen = Seen {
        method: parts.method.to_string(),
        path: parts
            .uri
            .path_and_query()
            .map_or_default(ToString::to_string),
        headers: parts
            .headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
            .collect(),
        body: bytes,
    };
    let reply = handler(seen);
    if reply.then == Then::Refuse {
        respond.send_reset(h2::Reason::REFUSED_STREAM);
        return;
    }
    let mut head = http::Response::builder().status(reply.status);
    for (name, value) in &reply.headers {
        head = head.header(*name, value);
    }
    let empty = reply.body.is_empty() && reply.then == Then::Answer;
    let mut stream = respond
        .send_response(head.body(()).unwrap(), empty)
        .unwrap();
    if reply.then == Then::Stall {
        std::future::pending::<()>().await;
    }
    if !empty {
        stream.send_data(Bytes::from(reply.body), true).unwrap();
    }
}
