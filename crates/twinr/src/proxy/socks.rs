//! The client side of SOCKS5 (RFC 1928) with username and password authentication (RFC 1929).
//! Every read takes an exact length the protocol fixes, so a hostile proxy can make twinr read
//! at most 262 bytes before the tunnel opens, and the session's connect timeout bounds the time.

use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::Proxy;
use crate::error::Error;
use crate::pool::Origin;
use crate::resolver::Names;

const VERSION: u8 = 5;
const NO_AUTHENTICATION: u8 = 0;
const USERNAME_PASSWORD: u8 = 2;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
const CONNECT: u8 = 1;
const IPV4: u8 = 1;
const DOMAIN: u8 = 3;
const IPV6: u8 = 4;
/// Reply codes after which another address of the same host may still connect: network
/// unreachable, host unreachable, connection refused, TTL expired, and address type not
/// supported, as an IPv4-only proxy answers an IPv6 address.
const UNREACHABLE: [u16; 5] = [3, HOST_UNREACHABLE, 5, 6, 8];
const HOST_UNREACHABLE: u16 = 4;
/// What [`Error::ProxyRefused`] carries when the proxy turns down the username and password, or
/// asks for them when none were given, as an HTTP proxy answers `407`.
pub(crate) const REFUSED_CREDENTIALS: u16 = 407;

/// How to reach a target through a SOCKS5 proxy.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct Socks5 {
    /// Whether the proxy may resolve the target's name (`socks5h://`), or twinr does and sends
    /// it an address (`socks5://`). The name goes to the proxy only when private addresses are
    /// allowed; else it gets the address that passed the private-address check, as an HTTP
    /// proxy's `CONNECT` does, so the proxy cannot resolve it again to a private one.
    remote_dns: bool,
    credentials: Option<(Vec<u8>, Vec<u8>)>,
}

impl Socks5 {
    pub(super) fn new(
        remote_dns: bool,
        credentials: Option<(Vec<u8>, Vec<u8>)>,
    ) -> Result<Self, Error> {
        let fits = |part: &[u8]| (1..=255).contains(&part.len());
        if let Some((user, password)) = &credentials
            && !(fits(user) && fits(password))
        {
            let reason = "a SOCKS5 username and password each take 1 to 255 bytes";
            return Err(Error::InvalidProxy(reason.to_owned()));
        }
        Ok(Self {
            remote_dns,
            credentials,
        })
    }

    pub(super) const fn scheme(&self) -> &'static str {
        if self.remote_dns { "socks5h" } else { "socks5" }
    }

    pub(super) const fn has_credentials(&self) -> bool {
        self.credentials.is_some()
    }

    /// Opens a tunnel to `target`. With remote DNS it gets the same local check an HTTP
    /// `CONNECT` gets and names the address that passed it, or the host by name when private
    /// addresses are allowed; otherwise twinr resolves it, keeps the addresses `private` allows and
    /// asks the proxy for each in turn until one connects.
    pub(super) async fn connect(
        &self,
        proxy: &Proxy,
        target: &Origin,
        names: &Names,
    ) -> Result<TcpStream, Error> {
        if self.remote_dns {
            let (stream, checked) = proxy.dial_checked(target, names).await?;
            let destination = match checked {
                Some(address) => destination_by_address(address),
                None => destination_by_name(target)?,
            };
            return self.handshake(stream, &destination).await;
        }
        let mut tried = Err(Error::ProxyRefused(HOST_UNREACHABLE));
        let mut addresses = names.dialable(target).await?.into_iter();
        while worth_another_address(&tried)
            && let Some(address) = addresses.next()
        {
            let destination = destination_by_address(address);
            tried = self.handshake(proxy.dial(names).await?, &destination).await;
        }
        tried
    }

    async fn handshake(
        &self,
        mut stream: TcpStream,
        destination: &[u8],
    ) -> Result<TcpStream, Error> {
        let method = if self.credentials.is_some() {
            USERNAME_PASSWORD
        } else {
            NO_AUTHENTICATION
        };
        stream.write_all(&[VERSION, 1, method]).await?;
        let [answered, chosen] = read(&mut stream).await?;
        if answered != VERSION {
            return Err(Error::ProxyFailed("not a SOCKS5 proxy"));
        }
        if chosen == NO_ACCEPTABLE_METHOD {
            return Err(Error::ProxyRefused(REFUSED_CREDENTIALS));
        }
        if chosen != method {
            return Err(Error::ProxyFailed(
                "SOCKS5 proxy chose a method twinr did not offer",
            ));
        }
        if let Some((user, password)) = &self.credentials {
            authenticate(&mut stream, user, password).await?;
        }
        stream.write_all(destination).await?;
        let [replied, reply, _, kind] = read(&mut stream).await?;
        if replied != VERSION {
            return Err(Error::ProxyFailed("SOCKS5 reply is not version 5"));
        }
        if reply != 0 {
            return Err(Error::ProxyRefused(u16::from(reply)));
        }
        skip_bound_address(&mut stream, kind).await?;
        Ok(stream)
    }
}

fn worth_another_address(tried: &Result<TcpStream, Error>) -> bool {
    matches!(tried, Err(Error::ProxyRefused(code)) if UNREACHABLE.contains(code))
}

/// A `CONNECT` request naming `target` as the URL does: an IP literal as an address, a name as
/// a name for the proxy to resolve.
fn destination_by_name(target: &Origin) -> Result<Vec<u8>, Error> {
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        return Ok(destination_by_address(SocketAddr::new(ip, target.port)));
    }
    let name = target.host.as_bytes();
    let length = u8::try_from(name.len())
        .map_err(|_| Error::InvalidUrl(format!("{} is too long for SOCKS5", target.host)))?;
    let mut request = vec![VERSION, CONNECT, 0, DOMAIN, length];
    request.extend_from_slice(name);
    request.extend_from_slice(&target.port.to_be_bytes());
    Ok(request)
}

fn destination_by_address(address: SocketAddr) -> Vec<u8> {
    let mut request = vec![VERSION, CONNECT, 0];
    match address.ip() {
        IpAddr::V4(ip) => {
            request.push(IPV4);
            request.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            request.push(IPV6);
            request.extend_from_slice(&ip.octets());
        }
    }
    request.extend_from_slice(&address.port().to_be_bytes());
    request
}

async fn authenticate(stream: &mut TcpStream, user: &[u8], password: &[u8]) -> Result<(), Error> {
    let mut message = vec![1];
    for part in [user, password] {
        message.push(u8::try_from(part.len()).unwrap_or(u8::MAX));
        message.extend_from_slice(part);
    }
    stream.write_all(&message).await?;
    let [version, status] = read(stream).await?;
    if version != 1 {
        return Err(Error::ProxyFailed("SOCKS5 login reply is not version 1"));
    }
    if status == 0 {
        Ok(())
    } else {
        Err(Error::ProxyRefused(REFUSED_CREDENTIALS))
    }
}

/// Reads past the address the proxy bound, which twinr has no use for.
async fn skip_bound_address(stream: &mut TcpStream, kind: u8) -> Result<(), Error> {
    let length = match kind {
        IPV4 => 4,
        IPV6 => 16,
        DOMAIN => {
            let [length] = read(stream).await?;
            usize::from(length)
        }
        _ => {
            return Err(Error::ProxyFailed(
                "SOCKS5 reply has an unknown address type",
            ));
        }
    };
    let mut bound = [0_u8; 255 + 2];
    let bound = bound.get_mut(..length + 2).unwrap_or_default();
    read_into(stream, bound).await
}

async fn read<const N: usize>(stream: &mut TcpStream) -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    read_into(stream, &mut bytes).await?;
    Ok(bytes)
}

async fn read_into(stream: &mut TcpStream, bytes: &mut [u8]) -> Result<(), Error> {
    match stream.read_exact(bytes).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Err(Error::ProxyFailed(
            "SOCKS5 proxy closed before the tunnel opened",
        )),
        Err(error) => Err(error.into()),
    }
}
