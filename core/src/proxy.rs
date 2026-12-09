//! An HTTP `CONNECT` proxy: the tunnel every connection of a session goes through.

use std::fmt;

use data_encoding::BASE64;
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use crate::error::Error;
use crate::pool::Origin;

/// The most a proxy's `CONNECT` response head may take.
const MAX_HEAD: usize = 16 * 1024;

/// An `http://[user:password@]host:port` proxy. Credentials go out as `Proxy-Authorization:
/// Basic` on every `CONNECT`, without waiting for a 407.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Proxy {
    address: Origin,
    authorization: Option<String>,
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proxy")
            .field("address", &self.address)
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Proxy {
    pub(crate) fn parse(text: &str) -> Result<Self, Error> {
        let invalid = |reason: &str| Error::InvalidProxy(reason.to_owned());
        let url = Url::parse(text).map_err(|_| invalid("not a URL"))?;
        if url.scheme() != "http" {
            return Err(invalid("only http:// proxies are supported so far"));
        }
        let host = url.host_str().ok_or_else(|| invalid("no host"))?;
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let port = url.port_or_known_default().unwrap_or(80);
        let decode = |part: &str| percent_decode_str(part).decode_utf8_lossy().into_owned();
        let authorization = match (url.username(), url.password()) {
            ("", None) => None,
            (user, password) => {
                let credentials = format!("{}:{}", decode(user), decode(password.unwrap_or("")));
                Some(format!("Basic {}", BASE64.encode(credentials.as_bytes())))
            }
        };
        Ok(Self {
            address: Origin { host, port },
            authorization,
        })
    }

    /// Opens a tunnel to `target`, sending `user_agent` the way Chrome does on `CONNECT`.
    pub(crate) async fn connect(
        &self,
        target: &Origin,
        user_agent: Option<&str>,
    ) -> Result<TcpStream, Error> {
        let mut stream =
            TcpStream::connect((self.address.host.as_str(), self.address.port)).await?;
        let authority = target.authority();
        let agent = user_agent.map_or_default(|agent| format!("User-Agent: {agent}\r\n"));
        let credentials = self
            .authorization
            .as_ref()
            .map_or_default(|credentials| format!("Proxy-Authorization: {credentials}\r\n"));
        let head = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n\
             {agent}{credentials}\r\n"
        );
        stream.write_all(head.as_bytes()).await?;
        let status = read_status(&mut stream).await?;
        let code = status.split(' ').nth(1).unwrap_or_default();
        if code.len() == 3 && code.starts_with('2') {
            Ok(stream)
        } else {
            Err(Error::ProxyRefused(status))
        }
    }
}

/// Reads the response head and returns its status line. Nothing may follow the head, since the
/// server says nothing before our ClientHello.
async fn read_status(stream: &mut TcpStream) -> Result<String, Error> {
    let mut head = Vec::new();
    let mut chunk = [0_u8; 1024];
    let refused = |reason: &str| Error::ProxyRefused(reason.to_owned());
    loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(refused("closed before answering CONNECT"));
        }
        head.extend_from_slice(chunk.get(..read).unwrap_or_default());
        if let Some(end) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            return status_line(&head, end);
        }
        if head.len() > MAX_HEAD {
            return Err(refused("CONNECT response head too long"));
        }
    }
}

fn status_line(head: &[u8], end: usize) -> Result<String, Error> {
    if end + 4 != head.len() {
        return Err(Error::ProxyRefused(
            "sent bytes after its CONNECT response".to_owned(),
        ));
    }
    let text = String::from_utf8_lossy(head);
    Ok(text.lines().next().unwrap_or_default().to_owned())
}

#[cfg(test)]
mod tests {
    use super::Proxy;
    use crate::Error;

    #[test]
    fn credentials_become_basic_authorization() {
        let proxy = Proxy::parse("http://us%40er:p%3Ass@de.proxy.example:8000").unwrap();
        assert_eq!(proxy.address.authority(), "de.proxy.example:8000");
        assert_eq!(
            proxy.authorization.as_deref(),
            Some("Basic dXNAZXI6cDpzcw==")
        );
        assert!(!format!("{proxy:?}").contains("dXN"));
        assert_eq!(
            Proxy::parse("http://[::1]:3128").unwrap().address.host,
            "::1"
        );
        assert_eq!(
            Proxy::parse("http://proxy.example").unwrap().authorization,
            None
        );
    }

    #[test]
    fn other_schemes_are_refused() {
        for text in [
            "socks5://proxy.example:1080",
            "https://proxy.example",
            "proxy:80",
        ] {
            assert!(
                matches!(Proxy::parse(text), Err(Error::InvalidProxy(_))),
                "{text}"
            );
        }
    }
}
