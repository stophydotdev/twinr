//! An in-process HTTPS server: BoringSSL with a fresh certificate for `localhost`, and the `h2`
//! crate, answering each request with a handler.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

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
#[derive(Debug)]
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
}

/// What the server answers.
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(&'static str, String)>,
    pub(crate) body: Vec<u8>,
}

impl Reply {
    pub(crate) fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    pub(crate) fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }
}

pub(crate) struct Server {
    pub(crate) port: u16,
    pub(crate) roots: Roots,
    connections: Arc<AtomicUsize>,
}

/// How the server behaves on top of answering requests.
#[derive(Clone, Copy)]
pub(crate) struct Options {
    /// The ALPN protocol list it picks from.
    pub(crate) alpn: &'static [u8],
    /// Sends GOAWAY after this many requests on a connection.
    pub(crate) requests_per_connection: Option<usize>,
}

type Handler = Arc<dyn Fn(Seen) -> Reply + Send + Sync>;

impl Server {
    pub(crate) async fn start(handler: impl Fn(Seen) -> Reply + Send + Sync + 'static) -> Self {
        let options = Options {
            alpn: H2,
            requests_per_connection: None,
        };
        Self::start_with(options, handler).await
    }

    pub(crate) async fn start_with(
        options: Options,
        handler: impl Fn(Seen) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let (roots, acceptor) = acceptor(options.alpn);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let handler: Handler = Arc::new(handler);
        let accepting = Arc::new(Accepting {
            acceptor,
            handler,
            connections: Arc::clone(&connections),
            limit: options.requests_per_connection,
        });
        tokio::spawn(accept(listener, accepting));
        Self {
            port,
            roots,
            connections,
        }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    pub(crate) fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

fn acceptor(alpn: &'static [u8]) -> (Roots, Arc<SslAcceptor>) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate = X509::from_der(certified.cert.der()).unwrap();
    let key = PKey::private_key_from_pkcs8(&certified.signing_key.serialize_der()).unwrap();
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
    limit: Option<usize>,
}

async fn accept(listener: TcpListener, accepting: Arc<Accepting>) {
    loop {
        let (tcp, _) = listener.accept().await.unwrap();
        accepting.connections.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(serve(tcp, Arc::clone(&accepting)));
    }
}

async fn serve(tcp: TcpStream, accepting: Arc<Accepting>) {
    let Ok(tls) = tokio_boring::accept(&accepting.acceptor, tcp).await else {
        return;
    };
    if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
        return;
    }
    let mut connection = h2::server::handshake(tls).await.unwrap();
    let mut served = 0;
    while let Some(Ok((request, respond))) = connection.accept().await {
        tokio::spawn(answer(request, respond, Arc::clone(&accepting.handler)));
        served += 1;
        if accepting.limit == Some(served) {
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
    let mut head = http::Response::builder().status(reply.status);
    for (name, value) in &reply.headers {
        head = head.header(*name, value);
    }
    let empty = reply.body.is_empty();
    let mut stream = respond
        .send_response(head.body(()).unwrap(), empty)
        .unwrap();
    if !empty {
        stream.send_data(Bytes::from(reply.body), true).unwrap();
    }
}
