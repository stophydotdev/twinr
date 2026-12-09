//! The `h2` server both clients talk to: `/small` answers 64 bytes, `/big/<n>` streams `n` bytes.

use std::future::poll_fn;
use std::io::{BufRead, Write};

use bytes::Bytes;
use h2::RecvStream;
use h2::server::SendResponse;
use tokio::net::{TcpListener, TcpStream};

use crate::BoxError;

pub(crate) const SMALL_BODY: usize = 64;
const CHUNK: usize = 1 << 20;

/// Serves on an ephemeral port, prints it, and stops when stdin closes.
pub(crate) fn run() -> Result<(), BoxError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;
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

async fn answer(request: http::Request<RecvStream>, respond: SendResponse<Bytes>, big: Bytes) {
    let path = request.uri().path();
    let size = match path.strip_prefix("/big/") {
        Some(size) => size.parse().unwrap_or(0),
        None => SMALL_BODY,
    };
    drop(request);
    stream_body(respond, big, size).await.ok();
}

async fn stream_body(
    mut respond: SendResponse<Bytes>,
    big: Bytes,
    size: usize,
) -> Result<(), BoxError> {
    let response = http::Response::builder()
        .header("content-type", "application/octet-stream")
        .header("content-length", size)
        .body(())?;
    let mut stream = respond.send_response(response, size == 0)?;
    let mut left = size;
    while left > 0 {
        stream.reserve_capacity(left.min(CHUNK));
        let granted = poll_fn(|cx| stream.poll_capacity(cx))
            .await
            .ok_or("stream closed")??;
        let len = granted.min(left).min(CHUNK);
        left -= len;
        stream.send_data(big.slice(..len), left == 0)?;
    }
    Ok(())
}
