//! One GET through either client, configured with the same SETTINGS and windows.

use std::net::SocketAddr;

use bytes::Bytes;
use tokio::net::TcpStream;
use twinr_h2::{H2Spec, Request};

use crate::BoxError;

const CHROME_LIKE: &str = include_str!("../../testdata/chrome_like.json");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Twinr,
    H2,
}

impl Kind {
    pub(crate) fn parse(name: &str) -> Result<Self, BoxError> {
        match name {
            "twinr" => Ok(Self::Twinr),
            "h2" => Ok(Self::H2),
            other => Err(format!("unknown client {other}").into()),
        }
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Twinr => "twinr",
            Self::H2 => "h2",
        }
    }
}

#[derive(Clone)]
pub(crate) enum Conn {
    Twinr(twinr_h2::Client),
    H2(h2::client::SendRequest<Bytes>),
}

/// The server under load, and its process so its CPU time can be read too.
pub(crate) struct Target {
    pub(crate) addr: SocketAddr,
    pub(crate) server_pid: u32,
    authority: Bytes,
}

impl Target {
    pub(crate) fn new(addr: SocketAddr, server_pid: u32) -> Self {
        Self {
            addr,
            server_pid,
            authority: Bytes::from(addr.to_string()),
        }
    }
}

impl Conn {
    /// Opens a connection. Both clients advertise Chrome's SETTINGS and connection window, so
    /// neither is held back by smaller flow-control windows.
    pub(crate) async fn open(kind: Kind, target: &Target) -> Result<Self, BoxError> {
        let tcp = TcpStream::connect(target.addr).await?;
        tcp.set_nodelay(true)?;
        match kind {
            Kind::Twinr => {
                let spec: H2Spec = serde_json::from_str(CHROME_LIKE)?;
                let (client, driver) = twinr_h2::connect(tcp, &spec);
                tokio::spawn(driver);
                Ok(Self::Twinr(client))
            }
            Kind::H2 => {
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
        }
    }

    /// GETs `path` and reads the whole body, returning its length.
    pub(crate) async fn get(&self, target: &Target, path: &'static str) -> Result<usize, BoxError> {
        match self {
            Self::Twinr(client) => twinr_get(client, target, path).await,
            Self::H2(send) => h2_get(send.clone(), target, path).await,
        }
    }
}

async fn twinr_get(
    client: &twinr_h2::Client,
    target: &Target,
    path: &'static str,
) -> Result<usize, BoxError> {
    let request = Request::new("GET", "http", target.authority.clone(), path)
        .header("user-agent", "bench")
        .header("accept", "*/*");
    let mut response = client.send(request).await?;
    if response.status != 200 {
        return Err(format!("status {}", response.status).into());
    }
    let mut len = 0;
    while let Some(chunk) = response.body.chunk().await {
        len += chunk?.len();
    }
    Ok(len)
}

async fn h2_get(
    send: h2::client::SendRequest<Bytes>,
    target: &Target,
    path: &'static str,
) -> Result<usize, BoxError> {
    let uri = format!("http://{}{path}", target.addr);
    let request = http::Request::get(uri)
        .header("user-agent", "bench")
        .header("accept", "*/*")
        .body(())?;
    let (response, _) = send.ready().await?.send_request(request, true)?;
    let response = response.await?;
    if response.status() != 200 {
        return Err(format!("status {}", response.status()).into());
    }
    let mut body = response.into_body();
    let mut len = 0;
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        body.flow_control().release_capacity(chunk.len())?;
        len += chunk.len();
    }
    Ok(len)
}
