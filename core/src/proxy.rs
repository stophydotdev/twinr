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
        match read_status(&mut stream).await? {
            200..=299 => Ok(stream),
            status => Err(Error::ProxyRefused(status)),
        }
    }
}

/// Reads the response head and returns its status code. Nothing may follow the head, since the
/// server says nothing before our ClientHello.
async fn read_status(stream: &mut TcpStream) -> Result<u16, Error> {
    let mut head = Vec::new();
    let mut chunk = [0_u8; 1024];
    let end = loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(Error::ProxyFailed("closed before answering CONNECT"));
        }
        head.extend_from_slice(chunk.get(..read).unwrap_or_default());
        if let Some(end) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
        if head.len() > MAX_HEAD {
            return Err(Error::ProxyFailed("CONNECT response head too long"));
        }
    };
    if end + 4 != head.len() {
        return Err(Error::ProxyFailed("sent bytes after its CONNECT response"));
    }
    status_code(&head)
}

/// The status code of an `HTTP/1.x NNN reason` status line: exactly three digits.
fn status_code(head: &[u8]) -> Result<u16, Error> {
    let malformed = Error::ProxyFailed("CONNECT response is not an HTTP/1.x status line");
    let Some(rest) = head.strip_prefix(b"HTTP/1.") else {
        return Err(malformed);
    };
    let Some(([minor, b' ', digits @ ..], end)) = rest.split_at_checked(5) else {
        return Err(malformed);
    };
    let separated = matches!(end.first(), Some(b' ' | b'\r'));
    if !minor.is_ascii_digit() || !separated || !digits.iter().all(u8::is_ascii_digit) {
        return Err(malformed);
    }
    Ok(digits
        .iter()
        .fold(0, |code, digit| code * 10 + u16::from(digit - b'0')))
}

#[cfg(test)]
mod tests {
    use super::{Proxy, status_code};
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
    fn status_lines_need_three_digits() {
        let code = |line: &str| status_code(format!("{line}\r\n\r\n").as_bytes()).ok();
        assert_eq!(code("HTTP/1.1 200 Connection established"), Some(200));
        assert_eq!(
            code("HTTP/1.0 407 Proxy Authentication Required"),
            Some(407)
        );
        assert_eq!(code("HTTP/1.1 204"), Some(204));
        for broken in [
            "HTTP/1.1 2xx OK",
            "HTTP/1.1 20 OK",
            "HTTP/1.1 2000 OK",
            "HTTP/2 200 OK",
        ] {
            assert_eq!(code(broken), None, "{broken}");
        }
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
