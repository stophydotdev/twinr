//! An in-process HTTPS server: BoringSSL with one certificate for `localhost` that every server
//! shares, and the `h2` crate, recording each request and answering it with a handler.

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};

use boring::pkey::PKey;
use boring::ssl::{AlpnError, SslAcceptor, SslMethod, select_next_proto};
use boring::x509::X509;
use bytes::Bytes;
use h2::RecvStream;
use h2::server::SendResponse;
use tokio::net::{TcpListener, TcpStream};
use twinr_tls::Roots;

use super::chromium_session;
use crate::Session;

static CERTIFIED: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();

/// What the server saw of one request.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Seen {
    /// The first value of the header `name`, or `-`.
    pub(crate) fn header(&self, name: &str) -> &str {
        let found = self.headers.iter().find(|(sent, _)| sent == name);
        found.map_or("-", |(_, value)| value)
    }

    /// Every `cookie` field joined, as HTTP/2 splits the header into crumbs; `-` for none.
    pub(crate) fn cookies(&self) -> String {
        let crumbs = self.headers.iter().filter(|(name, _)| name == "cookie");
        let crumbs: Vec<&str> = crumbs.map(|(_, value)| value.as_str()).collect();
        if crumbs.is_empty() {
            "-".to_owned()
        } else {
            crumbs.join("; ")
        }
    }
}

pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(&'static str, String)>,
    pub(crate) body: Vec<u8>,
    pub(crate) then: Then,
}

/// How the server answers a request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Then {
    Answer,
    /// With `RST_STREAM` `REFUSED_STREAM`, unprocessed.
    Refuse,
    /// With the reply's head, then never a byte of its body.
    Stall,
}

impl Reply {
    pub(crate) fn ok(body: impl Into<Vec<u8>>) -> Self {
        let body = body.into();
        Self {
            status: 200,
            headers: Vec::new(),
            body,
            then: Then::Answer,
        }
    }

    pub(crate) fn status(status: u16) -> Self {
        Self {
            status,
            ..Self::ok("")
        }
    }

    pub(crate) fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    pub(crate) fn then(mut self, then: Then) -> Self {
        self.then = then;
        self
    }
}

/// How the server behaves on top of answering requests.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Quirk {
    None,
    /// Picks HTTP/1.1 over ALPN.
    Http1,
    /// Sends GOAWAY after each request.
    GoAway,
    /// Drops a connection, without a word, when its second request arrives.
    AbortSecond,
    /// Holds its first TCP connection open without ever speaking TLS.
    SilentFirst,
}

pub(crate) struct Server {
    pub(crate) port: u16,
    pub(crate) roots: Roots,
    shared: Arc<Shared>,
}

struct Shared {
    acceptor: SslAcceptor,
    handler: Box<dyn Fn(&Seen) -> Reply + Send + Sync>,
    quirk: Quirk,
    seen: Mutex<Vec<Seen>>,
    connections: AtomicUsize,
    open: AtomicUsize,
}

impl Server {
    pub(crate) async fn start(handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Self {
        Self::start_with(Quirk::None, handler).await
    }

    pub(crate) async fn start_with(
        quirk: Quirk,
        handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let (certificate, key) = CERTIFIED.get_or_init(|| {
            let certified =
                rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
            (
                certified.cert.der().to_vec(),
                certified.signing_key.serialize_der(),
            )
        });
        let certificate = X509::from_der(certificate).unwrap();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(&certificate).unwrap();
        acceptor
            .set_private_key(&PKey::private_key_from_pkcs8(key).unwrap())
            .unwrap();
        let alpn: &[u8] = if quirk == Quirk::Http1 {
            b"\x08http/1.1"
        } else {
            b"\x02h2"
        };
        acceptor.set_alpn_select_callback(move |_, offered| {
            select_next_proto(alpn, offered).ok_or(AlpnError::NOACK)
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let shared = Arc::new(Shared {
            acceptor: acceptor.build(),
            handler: Box::new(handler),
            quirk,
            seen: Mutex::default(),
            connections: AtomicUsize::new(0),
            open: AtomicUsize::new(0),
        });
        let server = Self {
            port: listener.local_addr().unwrap().port(),
            roots: Roots::Pem(certificate.to_pem().unwrap()),
            shared: Arc::clone(&shared),
        };
        tokio::spawn(accept(listener, shared));
        server
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    /// A Chromium session that trusts every server.
    pub(crate) fn session(&self) -> Session {
        chromium_session(self.roots.clone()).build().unwrap()
    }

    /// Every request answered so far, in order.
    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.shared.seen.lock().unwrap().clone()
    }

    /// Connections accepted so far.
    pub(crate) fn connections(&self) -> usize {
        self.shared.connections.load(SeqCst)
    }

    /// Connections still being served.
    pub(crate) fn open(&self) -> usize {
        self.shared.open.load(SeqCst)
    }
}

async fn accept(listener: TcpListener, shared: Arc<Shared>) {
    let mut silent = Vec::new();
    loop {
        let (tcp, _) = listener.accept().await.unwrap();
        if shared.connections.fetch_add(1, SeqCst) == 0 && shared.quirk == Quirk::SilentFirst {
            silent.push(tcp);
            continue;
        }
        shared.open.fetch_add(1, SeqCst);
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            serve(tcp, &shared).await;
            shared.open.fetch_sub(1, SeqCst);
        });
    }
}

async fn serve(tcp: TcpStream, shared: &Arc<Shared>) {
    let Ok(tls) = tokio_boring::accept(&shared.acceptor, tcp).await else {
        return;
    };
    if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
        return;
    }
    let mut connection = h2::server::handshake(tls).await.unwrap();
    let mut requests = 0;
    while let Some(Ok((request, respond))) = connection.accept().await {
        requests += 1;
        if shared.quirk == Quirk::AbortSecond && requests == 2 {
            return;
        }
        tokio::spawn(answer(request, respond, Arc::clone(shared)));
        if shared.quirk == Quirk::GoAway {
            connection.graceful_shutdown();
        }
    }
}

async fn answer(
    request: http::Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    shared: Arc<Shared>,
) {
    let (parts, mut body) = request.into_parts();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        bytes.extend_from_slice(&chunk);
    }
    let headers = parts.headers.iter();
    let seen = Seen {
        method: parts.method.to_string(),
        path: parts
            .uri
            .path_and_query()
            .map_or_default(ToString::to_string),
        headers: headers
            .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
            .collect(),
        body: bytes,
    };
    let reply = (shared.handler)(&seen);
    shared.seen.lock().unwrap().push(seen);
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
