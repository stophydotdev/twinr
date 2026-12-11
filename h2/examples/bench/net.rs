use std::io::{BufRead, Write};
use std::net::SocketAddr;

use bytes::Bytes;
use h2::RecvStream;
use h2::server::SendResponse;
use tokio::net::{TcpListener, TcpStream};
use twinr_h2::{H2Spec, Request};

use crate::{BoxError, runtime};

pub(crate) const SMALL_BODY: usize = 64;
const CHUNK: usize = 1 << 20;
const MAX_BUFFERED: usize = 1 << 20;

/// Headers shaped like a CDN-fronted page's, sent never-indexed so each response carries them.
const SITE_HEADERS: [(&str, &str); 10] = [
    ("date", "Thu, 10 Dec 2026 23:30:00 GMT"),
    ("server", "cloudflare"),
    ("cf-ray", "8f1e2d3c4b5a6978-FRA"),
    (
        "cache-control",
        "private, max-age=0, no-store, no-cache, must-revalidate",
    ),
    ("etag", "W/\"5f3c9b2a-4d2e-8a1b\""),
    (
        "strict-transport-security",
        "max-age=31536000; includeSubDomains; preload",
    ),
    ("x-request-id", "0b6c5e1a-7f2d-4c3e-9a8b-1d2e3f4a5b6c"),
    (
        "set-cookie",
        "__cf_bm=Qk3vR8sTq1uYzW0pXo2nLm4kJh6gFd8sAa0.Zy-1765409400-1.0.1.1-AbCdEfGhIjKlMnOpQr; \
         path=/; expires=Thu, 10-Dec-26 23:59:59 GMT; domain=.example.com; HttpOnly; Secure; \
         SameSite=None",
    ),
    (
        "set-cookie",
        "session=8f14e45fceea167a5a36dedd4bea2543; Path=/; Max-Age=86400; HttpOnly; Secure",
    ),
    (
        "content-security-policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://static.example.com; \
         img-src * data:; frame-ancestors 'none'",
    ),
];

pub(crate) fn server() -> Result<(), BoxError> {
    let runtime = runtime()?;
    let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0"))?;
    writeln!(
        std::io::stdout().lock(),
        "{}",
        listener.local_addr()?.port()
    )?;
    runtime.spawn(accept(listener));
    for line in std::io::stdin().lock().lines() {
        line?;
    }
    runtime.shutdown_background();
    Ok(())
}

async fn accept(listener: TcpListener) {
    let big = Bytes::from(vec![7_u8; CHUNK]);
    while let Ok((tcp, _)) = listener.accept().await {
        if tcp.set_nodelay(true).is_ok() {
            tokio::spawn(serve(tcp, big.clone()));
        }
    }
}

async fn serve(tcp: TcpStream, big: Bytes) {
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(1_000);
    let Ok(mut connection) = builder.handshake::<_, Bytes>(tcp).await else {
        return;
    };
    while let Some(Ok((request, respond))) = connection.accept().await {
        tokio::spawn(answer(request, respond, big.clone()));
    }
}

async fn answer(
    request: http::Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    big: Bytes,
) -> Result<(), BoxError> {
    let size = request.uri().path().strip_prefix("/big/");
    let size = size.map_or(SMALL_BODY, |size| size.parse().unwrap_or(0));
    let mut response = http::Response::builder()
        .header("content-type", "application/octet-stream")
        .header("content-length", size)
        .body(())?;
    if request.uri().path() == "/headers" {
        for (name, value) in SITE_HEADERS {
            let mut value = http::HeaderValue::from_static(value);
            value.set_sensitive(true);
            response.headers_mut().append(name, value);
        }
    }
    let mut stream = respond.send_response(response, size == 0)?;
    let mut left = size;
    while left > 0 {
        stream.reserve_capacity(left.min(CHUNK));
        let granted = std::future::poll_fn(|cx| stream.poll_capacity(cx)).await;
        let len = granted.ok_or("stream closed")??.min(left).min(CHUNK);
        left -= len;
        stream.send_data(big.slice(..len), left == 0)?;
    }
    Ok(())
}

pub(crate) struct Target {
    pub(crate) addr: SocketAddr,
    pub(crate) authority: Bytes,
    pub(crate) server_pid: String,
}

#[derive(Clone)]
pub(crate) enum Conn {
    Twinr(twinr_h2::Client),
    H2(h2::client::SendRequest<Bytes>),
}

impl Conn {
    pub(crate) async fn open(kind: &str, target: &Target) -> Result<Self, BoxError> {
        let tcp = TcpStream::connect(target.addr).await?;
        tcp.set_nodelay(true)?;
        if kind == "twinr" {
            let spec: H2Spec =
                serde_json::from_str(include_str!("../../testdata/chrome_like.json"))?;
            let (client, driver) = twinr_h2::connect(tcp, &spec);
            tokio::spawn(driver);
            return Ok(Self::Twinr(client));
        }
        let (send, connection) = h2::client::Builder::new()
            .header_table_size(65_536)
            .enable_push(false)
            .initial_window_size(6_291_456)
            .initial_connection_window_size(15_728_640)
            .max_header_list_size(262_144)
            .handshake::<_, Bytes>(tcp)
            .await?;
        tokio::spawn(connection);
        Ok(Self::H2(send))
    }

    /// Fetches `path` whole, as twinr's sessions do: the twinr-h2 driver buffers the body.
    pub(crate) async fn get(&self, target: &Target, path: &'static str) -> Result<usize, BoxError> {
        let client = match self {
            Self::Twinr(client) => client,
            Self::H2(send) => return h2_get(send.clone(), target, path).await,
        };
        let mut response = client
            .send_buffered(request(target, path), MAX_BUFFERED)
            .await?;
        let len = response.body.read_all().await?.len();
        Ok(if response.status == 200 { len } else { 0 })
    }

    /// Fetches `path` chunk by chunk, keeping none of it.
    pub(crate) async fn stream(
        &self,
        target: &Target,
        path: &'static str,
    ) -> Result<usize, BoxError> {
        let client = match self {
            Self::Twinr(client) => client,
            Self::H2(send) => return h2_get(send.clone(), target, path).await,
        };
        let mut response = client.send(request(target, path)).await?;
        let mut len = 0;
        while let Some(chunk) = response.body.chunk().await {
            len += chunk?.len();
        }
        Ok(if response.status == 200 { len } else { 0 })
    }
}

fn request(target: &Target, path: &'static str) -> Request {
    Request::new("GET", "http", target.authority.clone(), path)
        .header("user-agent", "bench")
        .header("accept", "*/*")
}

async fn h2_get(
    send: h2::client::SendRequest<Bytes>,
    target: &Target,
    path: &str,
) -> Result<usize, BoxError> {
    let request = http::Request::get(format!("http://{}{path}", target.addr))
        .header("user-agent", "bench")
        .header("accept", "*/*")
        .body(())?;
    let (response, _) = send.ready().await?.send_request(request, true)?;
    let response = response.await?;
    let ok = response.status() == 200;
    let mut body = response.into_body();
    let mut len = 0;
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        body.flow_control().release_capacity(chunk.len())?;
        len += chunk.len();
    }
    Ok(if ok { len } else { 0 })
}
