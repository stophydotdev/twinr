use std::net::SocketAddr;
use std::time::Duration;
use std::{fmt, io};

use percent_encoding::percent_decode_str;
use tokio::net::TcpStream;
use url::{Host, Url};

use crate::error::Error;
use crate::pool::Origin;
use crate::resolver::Names;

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
    /// Tunnels with `CONNECT`, over TLS when the address says so.
    Http {
        preemptive_basic: Option<String>,
    },
    Socks5(socks::Socks5),
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (scheme, credentials) = match &self.kind {
            Kind::Http { preemptive_basic } if self.is_tls() => {
                ("https", preemptive_basic.is_some())
            }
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
            "http" => (over_http(credentials), 80),
            "https" => (over_http(credentials), 443),
            "socks5" => (Kind::Socks5(socks::Socks5::new(false, credentials)?), 1080),
            "socks5h" => (Kind::Socks5(socks::Socks5::new(true, credentials)?), 1080),
            _ => {
                let kinds = "only http://, https://, socks5:// and socks5h:// proxies";
                return Err(invalid(kinds));
            }
        };
        let port = url.port().unwrap_or(default_port);
        let address = Origin {
            tls: url.scheme() == "https",
            host,
            port,
        };
        Ok(Self { address, kind })
    }

    /// Whether the proxy itself is spoken to over TLS, as an `https://` one is.
    pub(crate) const fn is_tls(&self) -> bool {
        self.address.tls
    }

    pub(crate) const fn address(&self) -> &Origin {
        &self.address
    }

    /// What asks this proxy for a tunnel to `target`, by the address `checked` found when it did.
    pub(crate) fn asks<'a>(
        &'a self,
        target: &Origin,
        checked: Option<SocketAddr>,
        user_agent: Option<&'a str>,
    ) -> Connect<'a> {
        let preemptive_basic = match &self.kind {
            Kind::Http { preemptive_basic } => preemptive_basic.as_deref(),
            Kind::Socks5(_) => None,
        };
        Connect {
            authority: checked.map_or_else(|| target.authority(), |address| address.to_string()),
            user_agent,
            preemptive_basic,
        }
    }

    /// Opens a tunnel to `target` through a proxy spoken to in the clear, after checking it against `names`' private-address policy,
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
            Kind::Http { .. } => {
                let (stream, checked) = self.dial_checked(target, names).await?;
                self.asks(target, checked, user_agent).http1(stream).await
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
    pub(crate) async fn dial(&self, names: &Names) -> Result<TcpStream, Error> {
        let mut addresses = names.resolve(&self.address).await?;
        let last = addresses.pop().ok_or_else(|| Error::NoSuchHost {
            host: self.address.host.clone(),
        })?;
        Ok(connect_in_turn(addresses, last).await?)
    }
}

fn over_http(credentials: Option<(Vec<u8>, Vec<u8>)>) -> Kind {
    let preemptive_basic = credentials.map(basic);
    Kind::Http { preemptive_basic }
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

mod connect;
mod socks;
#[cfg(test)]
mod tests;
pub(crate) use connect::Connect;
use connect::basic;
