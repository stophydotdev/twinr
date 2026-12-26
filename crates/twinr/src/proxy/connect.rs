use data_encoding::BASE64;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use twinr_h2::Request;

use crate::error::Error;

const MAX_HEAD: usize = 16 * 1024;

/// A `CONNECT` as Chrome sends it to a proxy, but for the credentials, which go out before the
/// proxy asks for them.
pub(crate) struct Connect<'a> {
    pub(super) authority: String,
    pub(super) user_agent: Option<&'a str>,
    pub(super) preemptive_basic: Option<&'a str>,
}

impl Connect<'_> {
    fn login(&self) -> Option<String> {
        self.preemptive_basic.map(|basic| format!("Basic {basic}"))
    }

    /// The request that asks over HTTP/2.
    pub(crate) fn h2(&self) -> Request {
        let request = Request::new("CONNECT", "https", self.authority.clone(), "/");
        let agent = self.user_agent.map(str::to_owned);
        let fields = [("user-agent", agent), ("proxy-authorization", self.login())];
        let fields = fields.into_iter();
        fields
            .filter_map(|(name, value)| Some((name, value?)))
            .fold(request, |request, (name, value)| {
                request.header(name, value)
            })
    }

    /// Asks over HTTP/1.1 on `stream`, which then is the tunnel.
    pub(crate) async fn http1<S>(&self, mut stream: S) -> Result<S, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let authority = &self.authority;
        let agent = self.user_agent;
        let agent = agent.map_or_default(|agent| format!("User-Agent: {agent}\r\n"));
        let login = self.login();
        let login = login.map_or_default(|login| format!("Proxy-Authorization: {login}\r\n"));
        let head = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n\
             {agent}{login}\r\n"
        );
        stream.write_all(head.as_bytes()).await?;
        stream.flush().await?;
        match read_status(&mut stream).await? {
            (200..=299, false) => Ok(stream),
            (200..=299, true) => Err(Error::ProxyFailed("sent bytes after its CONNECT response")),
            (status, _) => Err(Error::ProxyRefused(status)),
        }
    }
}

pub(super) fn basic((mut pair, password): (Vec<u8>, Vec<u8>)) -> String {
    pair.push(b':');
    pair.extend(password);
    BASE64.encode(&pair)
}

/// The CONNECT response's status, and whether the proxy sent more than the head: a refusal often
/// carries a body, while an opened tunnel must start with nothing from the proxy.
async fn read_status(stream: &mut (impl AsyncRead + Unpin)) -> Result<(u16, bool), Error> {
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
    Ok((status_code(&head)?, end + 4 != head.len()))
}

pub(super) fn status_code(head: &[u8]) -> Result<u16, Error> {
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
