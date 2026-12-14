use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

use super::read_head;

/// A plain-HTTP server on loopback that hands each connection, after its first request head, to
/// a script, for answers the shared test server cannot give: slow bodies, lying lengths.
pub(super) struct Raw {
    pub(super) port: u16,
    hits: Arc<AtomicUsize>,
}

impl Raw {
    pub(super) async fn serve<F, A>(answer: F) -> Self
    where
        F: Fn(TcpStream, String) -> A + Send + Sync + 'static,
        A: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&hits);
        tokio::spawn(accept_each(listener, Arc::new(answer), counted));
        Self { port, hits }
    }

    pub(super) fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    pub(super) fn hits(&self) -> usize {
        self.hits.load(SeqCst)
    }
}

async fn accept_each<F, A>(listener: TcpListener, answer: Arc<F>, counted: Arc<AtomicUsize>)
where
    F: Fn(TcpStream, String) -> A + Send + Sync + 'static,
    A: Future<Output = ()> + Send + 'static,
{
    while let Ok((client, _)) = listener.accept().await {
        tokio::spawn(answer_one(
            client,
            Arc::clone(&answer),
            Arc::clone(&counted),
        ));
    }
}

async fn answer_one<F, A>(mut client: TcpStream, answer: Arc<F>, counted: Arc<AtomicUsize>)
where
    F: Fn(TcpStream, String) -> A,
    A: Future<Output = ()>,
{
    let head = read_head(&mut client).await;
    counted.fetch_add(1, SeqCst);
    answer(client, head).await;
}

/// Sends a 200 head announcing `chunks * chunk` bytes, then one chunk every `every`.
pub(super) async fn trickle(mut client: TcpStream, chunks: usize, chunk: usize, every: Duration) {
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        chunks * chunk
    );
    if client.write_all(head.as_bytes()).await.is_err() {
        return;
    }
    for _ in 0..chunks {
        tokio::time::sleep(every).await;
        if client.write_all(&vec![b'a'; chunk]).await.is_err() {
            return;
        }
    }
}

/// Sends `head` and `body` as they are, then holds the connection open.
pub(super) async fn verbatim(mut client: TcpStream, head: String, body: Vec<u8>) {
    client.write_all(head.as_bytes()).await.ok();
    client.write_all(&body).await.ok();
    tokio::time::sleep(super::PATIENCE).await;
}
