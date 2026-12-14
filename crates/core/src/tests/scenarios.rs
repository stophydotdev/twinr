//! What a scraping fleet asks of a session: proxies with a fresh login per try, redirects, codings,
//! deadlines and hedging, body caps under load, walls, and HTTP/1.1 and HTTP/2 servers that misbehave.

mod budget;
mod codings;
mod deadlines;
mod identity;
mod proxies;
mod raw;
mod transport;
mod walls;

use std::time::Duration;

use data_encoding::BASE64;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use super::chromium;
use super::server::Server;
use crate::{PrivateAddresses, Session, SessionBuilder};

/// A request no scenario should wait on longer than this.
const PATIENCE: Duration = Duration::from_secs(10);

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(PATIENCE, future)
        .await
        .expect("ran past every deadline")
}

/// A Chrome session trusting `server`'s certificate, refusing private addresses as a fleet does.
fn public_only(server: &Server) -> SessionBuilder {
    Session::builder()
        .persona(chromium())
        .roots(server.roots.clone())
        .private_addresses(PrivateAddresses::Block)
}

/// The `Proxy-Authorization` value a proxy sees for `user:password`.
fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        BASE64.encode(format!("{user}:{password}").as_bytes())
    )
}

/// The value of header `name` in a raw HTTP/1.1 head, matched case-insensitively.
fn head_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (field, value) = line.split_once(':')?;
        field.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// A proxy that reads one `CONNECT` head per connection and answers it with `status`, holding the
/// connection open after a refusal as some providers do.
async fn refusing_proxy(status: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(refuse_each(listener, status));
    port
}

async fn refuse_each(listener: TcpListener, status: u16) {
    while let Ok((client, _)) = listener.accept().await {
        tokio::spawn(refuse(client, status));
    }
}

async fn refuse(mut client: TcpStream, status: u16) {
    read_head(&mut client).await;
    let reason = format!("HTTP/1.1 {status} Refused\r\ncontent-length: 7\r\n\r\nrefused");
    client.write_all(reason.as_bytes()).await.ok();
    tokio::time::sleep(PATIENCE).await;
}

/// Runs every future on a task of its own, all at once, and returns what each gave.
async fn gather<T, F>(futures: impl IntoIterator<Item = F>) -> Vec<T>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    let mut running = JoinSet::new();
    for future in futures {
        running.spawn(future);
    }
    let mut done = Vec::new();
    while let Some(output) = running.join_next().await {
        done.push(output.unwrap());
    }
    done
}

/// A proxy that accepts connections and never answers, as a stalled exit does.
async fn silent_proxy() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((client, _)) = listener.accept().await {
            held.push(client);
        }
    });
    port
}

async fn read_head(client: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match client.read_u8().await {
            Ok(byte) => head.push(byte),
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}
