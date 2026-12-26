use std::future::poll_fn;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};

use boring::pkey::PKey;
use boring::ssl::{AlpnError, Ssl, SslAcceptor, SslMethod, select_next_proto};
use boring::x509::X509;
use bytes::Bytes;
use h2::RecvStream;
use h2::server::SendResponse;
use tokio::net::{TcpListener, TcpStream};
use twinr_tls::{Roots, ffi};

use super::chromium_session;
use crate::hints::tests::alps;
use crate::{Browser, Os, PrivateAddresses, Session, SessionBuilder};

static CERTIFIED: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();

#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Seen {
    pub(crate) fn header(&self, name: &str) -> &str {
        let found = self.headers.iter().find(|(sent, _)| sent == name);
        found.map_or("-", |(_, value)| value)
    }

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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Then {
    Answer,
    Refuse,
    /// Sends the head and the body without ending it, then waits.
    Stall,
    /// Waits before the head.
    StallHead,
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Quirk {
    None,
    Http1,
    Plain,
    GoAway,
    AbortSecond,
    SilentFirst,
    /// The first connection's SETTINGS allow no concurrent streams.
    ZeroStreamsFirst,
    /// Allows extended `CONNECT`, each taken by [`Server::connect`], and speaks HTTP/1.1 too.
    Tunnels,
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
    alps: Vec<u8>,
    seen: Mutex<Vec<Seen>>,
    resets: Mutex<Vec<h2::Reason>>,
    resumed: Mutex<Vec<bool>>,
    connections: AtomicUsize,
    open: AtomicUsize,
    connects: Connects,
}

impl Server {
    pub(crate) async fn start(handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Self {
        Self::start_with(Quirk::None, handler).await
    }

    pub(crate) async fn start_with(
        quirk: Quirk,
        handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    ) -> Self {
        Self::launch(quirk, None, handler).await
    }

    /// A server whose ALPS settings, at the new codepoint, carry an `ACCEPT_CH` frame asking
    /// for `hints` for its own origin.
    pub(crate) async fn start_alps(
        hints: &'static str,
        handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    ) -> Self {
        Self::launch(Quirk::None, Some(hints), handler).await
    }

    async fn launch(
        quirk: Quirk,
        hints: Option<&'static str>,
        handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let (acceptor, certificate) = acceptor(quirk);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = format!("https://localhost:{port}");
        let settings = hints.map(|hints| alps(&[(&origin, hints)]));
        let shared = Arc::new(Shared {
            acceptor,
            handler: Box::new(handler),
            quirk,
            alps: settings.unwrap_or_default(),
            seen: Mutex::default(),
            resets: Mutex::new(Vec::new()),
            resumed: Mutex::default(),
            connections: AtomicUsize::new(0),
            open: AtomicUsize::new(0),
            connects: Connects::new(),
        });
        let server = Self {
            port,
            roots: Roots::Pem(certificate.to_pem().unwrap()),
            shared: Arc::clone(&shared),
        };
        tokio::spawn(accept(listener, shared));
        server
    }

    pub(crate) fn url(&self, path: &str) -> String {
        let scheme = if self.shared.quirk == Quirk::Plain {
            "http"
        } else {
            "https"
        };
        format!("{scheme}://localhost:{}{path}", self.port)
    }

    pub(crate) fn session(&self) -> Session {
        chromium_session(self.roots.clone()).build().unwrap()
    }

    /// A Chrome 159 session, whose persona speaks HTTP/1.1.
    pub(crate) fn chrome(&self) -> SessionBuilder {
        let builder = Session::builder().browser(Browser::Chrome).os(Os::Linux);
        let builder = builder.version(159).roots(self.roots.clone());
        builder.private_addresses(PrivateAddresses::Allow)
    }

    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.shared.seen.lock().unwrap().clone()
    }

    /// The codes of the `RST_STREAM`s the client sent on streams the server stalled.
    pub(crate) fn resets(&self) -> Vec<h2::Reason> {
        self.shared.resets.lock().unwrap().clone()
    }

    /// Whether each connection that finished its handshake resumed an earlier one, in order.
    pub(crate) fn resumed(&self) -> Vec<bool> {
        self.shared.resumed.lock().unwrap().clone()
    }

    pub(crate) fn connections(&self) -> usize {
        self.shared.connections.load(SeqCst)
    }

    pub(crate) fn open(&self) -> usize {
        self.shared.open.load(SeqCst)
    }
}

/// What accepts TLS with the certificate every test server has, and that certificate.
fn acceptor(quirk: Quirk) -> (SslAcceptor, X509) {
    let (certificate, key) = CERTIFIED.get_or_init(|| {
        let certified = rcgen::generate_simple_self_signed(
            [
                "localhost",
                "1.1.1.1",
                "h1.test",
                "*.example.com",
                "*.example.org",
                "*.example.net",
            ]
            .map(str::to_owned)
            .to_vec(),
        )
        .unwrap();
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
    let alpn: &[u8] = match quirk {
        Quirk::Http1 => b"\x08http/1.1",
        Quirk::Tunnels => b"\x02h2\x08http/1.1",
        Quirk::None
        | Quirk::Plain
        | Quirk::GoAway
        | Quirk::AbortSecond
        | Quirk::SilentFirst
        | Quirk::ZeroStreamsFirst => b"\x02h2",
    };
    acceptor.set_alpn_select_callback(move |_, offered| {
        select_next_proto(alpn, offered).ok_or(AlpnError::NOACK)
    });
    (acceptor.build(), certificate)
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
        tokio::spawn(connection(tcp, shared));
    }
}

async fn connection(tcp: TcpStream, shared: Arc<Shared>) {
    if shared.quirk == Quirk::Plain {
        http1::serve(tcp, Arc::clone(&shared)).await;
    } else {
        serve(tcp, &shared).await;
    }
    shared.open.fetch_sub(1, SeqCst);
}

async fn serve(tcp: TcpStream, shared: &Arc<Shared>) {
    let mut ssl = Ssl::new(shared.acceptor.context()).unwrap();
    if !shared.alps.is_empty() {
        ffi::set_alps_use_new_codepoint(&mut ssl, true);
        ffi::add_application_settings(&mut ssl, b"h2", &shared.alps).unwrap();
    }
    let accepting = tokio_boring::SslStreamBuilder::new(ssl, tcp).accept();
    let Ok(tls) = accepting.await else {
        return;
    };
    let resumed = tls.ssl().session_reused();
    shared.resumed.lock().unwrap().push(resumed);
    if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
        return http1::serve(tls, Arc::clone(shared)).await;
    }
    let mut builder = h2::server::Builder::new();
    let first = shared.connections.load(SeqCst) == 1;
    if shared.quirk == Quirk::ZeroStreamsFirst && first {
        builder.max_concurrent_streams(0);
    }
    if shared.quirk == Quirk::Tunnels {
        builder.enable_connect_protocol();
    }
    let mut connection = builder.handshake(tls).await.unwrap();
    let mut requests = 0;
    while let Some(Ok((request, respond))) = connection.accept().await {
        requests += 1;
        if request.method() == http::Method::CONNECT {
            shared.connects.sent.send((request, respond)).unwrap();
            continue;
        }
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
    if reply.then == Then::StallHead {
        let reset = poll_fn(|cx| respond.poll_reset(cx)).await;
        return shared.resets.lock().unwrap().extend(reset.ok());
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
        stream.send_data(Bytes::from(reply.body), false).unwrap();
        let reset = poll_fn(|cx| stream.poll_reset(cx)).await;
        return shared.resets.lock().unwrap().extend(reset.ok());
    }
    if !empty {
        stream.send_data(Bytes::from(reply.body), true).unwrap();
    }
}

mod connects;
mod http1;
mod tls_proxy;
pub(crate) use connects::Connect;
use connects::Connects;
pub(crate) use http1::Proxy;
pub(crate) use tls_proxy::TlsProxy;
