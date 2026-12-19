use std::net::SocketAddr;
use std::time::Duration;
use std::{fmt, io};

use data_encoding::BASE64;
use percent_encoding::percent_decode_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::{Host, Url};

use crate::error::Error;
use crate::pool::Origin;
use crate::resolver::Names;

const MAX_HEAD: usize = 16 * 1024;
/// How long each of a proxy's addresses but its last gets to accept the connection before the
/// next is tried: room for a SYN lost once, which is sent again after 1 second.
const PER_ADDRESS: Duration = Duration::from_secs(2);

#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct Proxy {
    address: Origin,
    kind: Kind,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Kind {
    Http { preemptive_basic: Option<String> },
    Socks5(socks::Socks5),
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (scheme, credentials) = match &self.kind {
            Kind::Http { preemptive_basic } => ("http", preemptive_basic.is_some()),
            Kind::Socks5(socks) => (socks.scheme(), socks.has_credentials()),
        };
        f.debug_struct("Proxy")
            .field("scheme", &scheme)
            .field("address", &self.address)
            .field("credentials", &credentials.then_some("<redacted>"))
            .finish()
    }
}

impl Proxy {
    pub(crate) fn parse(text: &str) -> Result<Self, Error> {
        let invalid = |reason: &str| Error::InvalidProxy(reason.to_owned());
        let url = Url::parse(text).map_err(|_| invalid("not a URL"))?;
        let decode = |part: &str| percent_decode_str(part).collect::<Vec<u8>>();
        let host = url.host_str().ok_or_else(|| invalid("no host"))?;
        let host = String::from_utf8(decode(host)).map_err(|_| invalid("host is not UTF-8"))?;
        let host = match Host::parse(&host).map_err(|_| invalid("not a host name or address"))? {
            Host::Domain(name) => name,
            Host::Ipv4(ip) => ip.to_string(),
            Host::Ipv6(ip) => ip.to_string(),
        };
        let credentials = match (url.username(), url.password()) {
            ("", None) => None,
            (user, password) => Some((decode(user), decode(password.unwrap_or("")))),
        };
        let (kind, default_port) = match url.scheme() {
            "http" => {
                let preemptive_basic = credentials.map(basic);
                (Kind::Http { preemptive_basic }, 80)
            }
            "socks5" => (Kind::Socks5(socks::Socks5::new(false, credentials)?), 1080),
            "socks5h" => (Kind::Socks5(socks::Socks5::new(true, credentials)?), 1080),
            _ => return Err(invalid("only http://, socks5:// and socks5h:// proxies")),
        };
        let port = url.port().unwrap_or(default_port);
        let address = Origin {
            tls: false,
            host,
            port,
        };
        Ok(Self { address, kind })
    }

    /// Opens a tunnel to `target` after checking it against `names`' private-address policy,
    /// which runs while the proxy is dialed: a forbidden target may see a TCP connection to the
    /// proxy opened and closed, but no byte about the target, no `CONNECT` or SOCKS greeting,
    /// ever reaches the proxy. Over
    /// HTTP it sends `user_agent` on `CONNECT` the way Chrome does; SOCKS5 has no place for it.
    pub(crate) async fn connect(
        &self,
        target: &Origin,
        user_agent: Option<&str>,
        names: &Names,
    ) -> Result<TcpStream, Error> {
        match &self.kind {
            Kind::Http { preemptive_basic } => {
                let (stream, checked) = self.dial_checked(target, names).await?;
                let authority =
                    checked.map_or_else(|| target.authority(), |address| address.to_string());
                http_connect(stream, &authority, user_agent, preemptive_basic.as_deref()).await
            }
            Kind::Socks5(socks) => socks.connect(self, target, names).await,
        }
    }

    /// Connects to the proxy while `names` checks `target`, which fails first when it fails: the
    /// connection is dropped before a byte is written to it.
    async fn dial_checked(
        &self,
        target: &Origin,
        names: &Names,
    ) -> Result<(TcpStream, Option<SocketAddr>), Error> {
        let dialing = async { Ok::<_, Error>(self.dial(names).await) };
        let (checked, dialed) = tokio::try_join!(names.check_tunnel(target), dialing)?;
        Ok((dialed?, checked))
    }

    /// Connects to the proxy at the addresses `names` resolves it to, cached as any host's, each
    /// in turn; every one but the last has [`PER_ADDRESS`] to answer.
    async fn dial(&self, names: &Names) -> Result<TcpStream, Error> {
        let mut addresses = names.resolve(&self.address).await?;
        let last = addresses.pop().ok_or_else(|| Error::NoSuchHost {
            host: self.address.host.clone(),
        })?;
        Ok(connect_in_turn(addresses, last).await?)
    }
}

/// Connects to each of `addresses`, given [`PER_ADDRESS`] each, then to `last` with no limit.
async fn connect_in_turn(addresses: Vec<SocketAddr>, last: SocketAddr) -> io::Result<TcpStream> {
    for address in addresses {
        let connecting = tokio::time::timeout(PER_ADDRESS, TcpStream::connect(address));
        if let Ok(Ok(stream)) = connecting.await {
            return Ok(stream);
        }
    }
    TcpStream::connect(last).await
}

fn basic((mut pair, password): (Vec<u8>, Vec<u8>)) -> String {
    pair.push(b':');
    pair.extend(password);
    BASE64.encode(&pair)
}

async fn http_connect(
    mut stream: TcpStream,
    authority: &str,
    user_agent: Option<&str>,
    preemptive_basic: Option<&str>,
) -> Result<TcpStream, Error> {
    let agent = user_agent.map_or_default(|agent| format!("User-Agent: {agent}\r\n"));
    let credentials =
        preemptive_basic.map_or_default(|basic| format!("Proxy-Authorization: Basic {basic}\r\n"));
    let head = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n\
         {agent}{credentials}\r\n"
    );
    stream.write_all(head.as_bytes()).await?;
    match read_status(&mut stream).await? {
        (200..=299, false) => Ok(stream),
        (200..=299, true) => Err(Error::ProxyFailed("sent bytes after its CONNECT response")),
        (status, _) => Err(Error::ProxyRefused(status)),
    }
}

/// The CONNECT response's status, and whether the proxy sent more than the head: a refusal often
/// carries a body, while an opened tunnel must start with nothing from the proxy.
async fn read_status(stream: &mut TcpStream) -> Result<(u16, bool), Error> {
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

mod socks;
#[cfg(test)]
mod tests;
