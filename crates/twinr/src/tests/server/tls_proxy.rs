use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use boring::ssl::{Ssl, SslAcceptor};
use bytes::Bytes;
use h2::server::SendResponse;
use h2::{Reason, RecvStream, SendStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio_boring::SslStream;

use super::{Quirk, acceptor};

/// A proxy spoken to over TLS, with the certificate every test server has. It tunnels every
/// `CONNECT` to `127.0.0.1:target`, whatever that names, and given a login answers 407 to one
/// without it.
pub(crate) struct TlsProxy {
    pub(crate) port: u16,
    seen: Arc<Seen>,
}

#[derive(Default)]
struct Seen {
    target: u16,
    login: Option<&'static str>,
    /// Whether each HTTP/2 connection is told to go away once it has carried one tunnel.
    goes_away: bool,
    handshakes: Mutex<Vec<bool>>,
    heads: Mutex<Vec<String>>,
    open: AtomicUsize,
    resets: Mutex<Vec<Reason>>,
}

impl TlsProxy {
    /// A proxy that speaks HTTP/1.1 alone given [`Quirk::Http1`], and else HTTP/2.
    pub(crate) async fn start(target: u16, quirk: Quirk, login: Option<&'static str>) -> Self {
        let (acceptor, _) = acceptor(quirk);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Seen {
            target,
            login,
            goes_away: quirk == Quirk::GoAway,
            ..Seen::default()
        });
        tokio::spawn(accept(listener, acceptor, Arc::clone(&seen)));
        Self { port, seen }
    }

    pub(crate) fn url(&self) -> String {
        format!("https://localhost:{}", self.port)
    }

    /// Whether each connection that finished its handshake resumed an earlier one, in order.
    pub(crate) fn handshakes(&self) -> Vec<bool> {
        self.seen.handshakes.lock().unwrap().clone()
    }

    /// Every `CONNECT` received, in order: an HTTP/1.1 one's head, or an HTTP/2 one's authority
    /// and fields, a line each.
    pub(crate) fn heads(&self) -> Vec<String> {
        self.seen.heads.lock().unwrap().clone()
    }

    /// The code of the `RST_STREAM` that ended the first HTTP/2 tunnel to end.
    pub(crate) async fn reset(&self) -> Reason {
        let first = || self.seen.resets.lock().unwrap().first().copied();
        while first().is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        first().unwrap()
    }

    /// How many connections are open.
    pub(crate) fn open(&self) -> usize {
        self.seen.open.load(SeqCst)
    }
}

async fn accept(listener: TcpListener, acceptor: SslAcceptor, seen: Arc<Seen>) {
    while let Ok((tcp, _)) = listener.accept().await {
        let ssl = Ssl::new(acceptor.context()).unwrap();
        tokio::spawn(connection(ssl, tcp, Arc::clone(&seen)));
    }
}

async fn connection(ssl: Ssl, tcp: TcpStream, seen: Arc<Seen>) {
    let accepting = tokio_boring::SslStreamBuilder::new(ssl, tcp).accept();
    let Ok(tls) = accepting.await else {
        return;
    };
    let resumed = tls.ssl().session_reused();
    seen.handshakes.lock().unwrap().push(resumed);
    seen.open.fetch_add(1, SeqCst);
    if tls.ssl().selected_alpn_protocol() == Some(b"h2") {
        over_h2(tls, &seen).await;
    } else {
        over_http1(tls, &seen).await;
    }
    seen.open.fetch_sub(1, SeqCst);
}

async fn over_http1(mut client: SslStream<TcpStream>, seen: &Seen) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let Ok(byte) = client.read_u8().await else {
            return;
        };
        head.push(byte);
    }
    let head = String::from_utf8(head).unwrap();
    seen.heads.lock().unwrap().push(head.clone());
    let refused = seen.login.is_some_and(|login| !head.contains(login));
    let answer = if refused {
        "407 Proxy Authentication Required"
    } else {
        "200 OK"
    };
    let answer = format!("HTTP/1.1 {answer}\r\n\r\n");
    client.write_all(answer.as_bytes()).await.unwrap();
    if !refused {
        let mut target = TcpStream::connect(("127.0.0.1", seen.target))
            .await
            .unwrap();
        copy_bidirectional(&mut client, &mut target).await.ok();
    }
}

async fn over_h2(client: SslStream<TcpStream>, seen: &Arc<Seen>) {
    let Ok(mut connection) = h2::server::handshake(client).await else {
        return;
    };
    while let Some(Ok((request, respond))) = connection.accept().await {
        let fields = request.headers().iter();
        let fields = fields.map(|(name, value)| format!("{name}: {}\n", value.to_str().unwrap()));
        let head = format!("{}\n{}", request.uri(), fields.collect::<String>());
        seen.heads.lock().unwrap().push(head.clone());
        let refused = seen.login.is_some_and(|login| !head.contains(login));
        tokio::spawn(tunnel(
            request.into_body(),
            respond,
            refused,
            Arc::clone(seen),
        ));
        if seen.goes_away {
            connection.graceful_shutdown();
        }
    }
}

async fn tunnel(
    from: RecvStream,
    mut respond: SendResponse<Bytes>,
    refused: bool,
    seen: Arc<Seen>,
) {
    let status = if refused { 407 } else { 200 };
    let head = http::Response::builder().status(status).body(()).unwrap();
    let into = respond.send_response(head, refused).unwrap();
    if refused {
        return;
    }
    let target = TcpStream::connect(("127.0.0.1", seen.target))
        .await
        .unwrap();
    let (read, write) = target.into_split();
    let down = tokio::spawn(down(read, into));
    let ended = up(from, write).await;
    down.abort();
    let reason = ended.err().and_then(|error| error.reason());
    seen.resets.lock().unwrap().extend(reason);
}

async fn up(
    mut from: RecvStream,
    mut into: tokio::net::tcp::OwnedWriteHalf,
) -> Result<(), h2::Error> {
    while let Some(chunk) = from.data().await {
        let chunk = chunk?;
        from.flow_control().release_capacity(chunk.len())?;
        into.write_all(&chunk).await.ok();
    }
    Ok(())
}

async fn down(mut from: tokio::net::tcp::OwnedReadHalf, mut into: SendStream<Bytes>) {
    let mut chunk = vec![0; 16 * 1024];
    while let Ok(read @ 1..) = from.read(&mut chunk).await {
        let bytes = Bytes::copy_from_slice(&chunk[..read]);
        if into.send_data(bytes, false).is_err() {
            return;
        }
    }
    into.send_data(Bytes::new(), true).ok();
}
