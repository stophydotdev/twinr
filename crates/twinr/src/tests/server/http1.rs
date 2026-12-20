use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};

use super::{Reply, Seen, Shared, Then};

/// Answers HTTP/1.1 requests on one connection, kept alive, until the client closes it or a
/// reply refuses: a refused request is read and the connection closed without a response.
pub(super) async fn serve(mut io: impl AsyncRead + AsyncWrite + Unpin, shared: Arc<Shared>) {
    let mut unread = Vec::new();
    while let Some(seen) = request(&mut io, &mut unread).await {
        let reply = (shared.handler)(&seen);
        shared.seen.lock().unwrap().push(seen.clone());
        if reply.then == Then::Refuse {
            return;
        }
        if reply.then == Then::StallHead {
            std::future::pending::<()>().await;
        }
        if io.write_all(&response(&reply, &seen.method)).await.is_err() {
            return;
        }
        if reply.then == Then::Stall {
            std::future::pending::<()>().await;
        }
    }
}

async fn request(io: &mut (impl AsyncRead + Unpin), unread: &mut Vec<u8>) -> Option<Seen> {
    while head_end(unread).is_none() {
        fill(io, unread).await?;
    }
    let head = String::from_utf8(unread.drain(..head_end(unread)?).collect()).unwrap();
    let mut lines = head.trim_end().split("\r\n");
    let mut request_line = lines.next().unwrap().split(' ');
    let (method, path) = (request_line.next().unwrap(), request_line.next().unwrap());
    let headers: Vec<(String, String)> = lines
        .map(|line| line.split_once(": ").unwrap())
        .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
        .collect();
    let length = headers.iter().find(|(name, _)| name == "content-length");
    let length = length.map_or(0, |(_, value)| value.parse().unwrap());
    while unread.len() < length {
        fill(io, unread).await?;
    }
    Some(Seen {
        method: method.to_owned(),
        path: path.to_owned(),
        headers,
        body: unread.drain(..length).collect(),
    })
}

fn head_end(unread: &[u8]) -> Option<usize> {
    let at = unread.windows(4).position(|end| end == b"\r\n\r\n")?;
    Some(at + 4)
}

async fn fill(io: &mut (impl AsyncRead + Unpin), unread: &mut Vec<u8>) -> Option<()> {
    let mut chunk = [0; 4096];
    let read = io.read(&mut chunk).await.ok().filter(|read| *read > 0)?;
    unread.extend_from_slice(&chunk[..read]);
    Some(())
}

/// The reply framed by `content-length`, or as one chunk when it sets
/// `transfer-encoding: chunked`. A stalled reply announces one byte more than it sends, so its
/// body never ends.
fn response(reply: &Reply, method: &str) -> Vec<u8> {
    let fields = reply.headers.iter();
    let fields: Vec<String> = fields
        .map(|(name, value)| format!("{name}: {value}"))
        .collect();
    let fields: String = fields.iter().map(|field| field.clone() + "\r\n").collect();
    let chunked = reply
        .headers
        .iter()
        .any(|(name, _)| *name == "transfer-encoding");
    let bodiless = method == "HEAD" || matches!(reply.status, 204 | 304);
    let length = reply.body.len();
    let announced = length + usize::from(reply.then == Then::Stall);
    let framed = (!chunked && !bodiless).then(|| format!("Content-Length: {announced}\r\n"));
    let status = reply.status;
    let head = format!(
        "HTTP/1.1 {status} Twinr\r\n{fields}{}\r\n",
        framed.unwrap_or_default()
    );
    let body = match (bodiless, chunked) {
        (true, _) => Vec::new(),
        (false, true) => {
            let size = format!("{length:x}\r\n");
            [size.as_bytes(), &reply.body, b"\r\n0\r\n\r\n"].concat()
        }
        (false, false) => reply.body.clone(),
    };
    [head.into_bytes(), body].concat()
}

/// A proxy that tunnels every `CONNECT` to `127.0.0.1:port`, whatever host it names, so a session
/// reaches a local server under a name that is not `localhost`. It keeps each `CONNECT` head and,
/// given `credentials`, answers 407 to a head without them as `Basic` proxy authorization.
pub(crate) struct Proxy {
    pub(crate) port: u16,
    heads: Arc<Mutex<Vec<String>>>,
}

impl Proxy {
    pub(crate) async fn start(port: u16, credentials: Option<&'static str>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap().port();
        let heads = Arc::new(Mutex::new(Vec::new()));
        tokio::spawn(tunnels(listener, port, credentials, Arc::clone(&heads)));
        Self { port: proxy, heads }
    }

    /// The proxy URL a session is given.
    pub(crate) fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Every `CONNECT` head received, in order.
    pub(crate) fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }

    /// The request line of every `CONNECT` received, in order.
    pub(crate) fn connects(&self) -> Vec<String> {
        let heads = self.heads();
        heads
            .iter()
            .filter_map(|head| head.lines().next())
            .map(str::to_owned)
            .collect()
    }
}

async fn tunnels(
    listener: TcpListener,
    port: u16,
    credentials: Option<&'static str>,
    heads: Arc<Mutex<Vec<String>>>,
) {
    while let Ok((client, _)) = listener.accept().await {
        tokio::spawn(tunnel(client, port, credentials, Arc::clone(&heads)));
    }
}

async fn tunnel(
    mut client: TcpStream,
    port: u16,
    credentials: Option<&str>,
    heads: Arc<Mutex<Vec<String>>>,
) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let Ok(byte) = client.read_u8().await else {
            return;
        };
        head.push(byte);
    }
    let head = String::from_utf8(head).unwrap();
    heads.lock().unwrap().push(head.clone());
    let authorization = |expected| format!("Proxy-Authorization: Basic {expected}\r\n");
    if credentials.is_some_and(|expected| !head.contains(&authorization(expected))) {
        let refusal = b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
        client.write_all(refusal).await.unwrap();
        return;
    }
    let mut target = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .unwrap();
    copy_bidirectional(&mut client, &mut target).await.ok();
}
