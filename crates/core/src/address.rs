use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::net::lookup_host;

use crate::error::Error;
use crate::pool::Origin;

/// Whether a session may connect to addresses that are not public: loopback, private networks,
/// link-local addresses such as the `169.254.169.254` cloud metadata service, and every other
/// range [`is_public`] refuses.
///
/// [`Block`](Self::Block) is the default, so a URL from an untrusted user cannot reach the
/// machine's own network. Each host is resolved, every address checked, and the connection dials
/// only an address that passed, so DNS that answers differently the second time cannot slip past.
/// Every redirect hop is checked the same way. Through an `http://` or `socks5h://` proxy, the
/// URL's host is resolved locally and every address it has must be public before `CONNECT` goes
/// out. `CONNECT` names the host, not the address, and the proxy resolves it again with its own
/// DNS, so through such a proxy the check covers only what local DNS answers. Through a
/// `socks5://` proxy the host is resolved locally and the proxy is asked only for addresses that
/// passed, as a direct connection dials them. The proxy's own address is never checked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrivateAddresses {
    /// Refuse hosts that are not public with [`Error::PrivateAddress`].
    #[default]
    Block,
    /// Connect to any address, as for a server on the same machine or network.
    Allow,
}

/// IPv4 ranges the IANA special-purpose registry marks not globally reachable, plus multicast and
/// Azure's platform address, which answers only inside Azure as AWS's metadata address does.
/// `192.0.0.0/24` is refused whole, its two global anycast addresses included.
pub(crate) const NOT_PUBLIC_V4: [(Ipv4Addr, u32, &str); 16] = [
    (Ipv4Addr::UNSPECIFIED, 8, "this network, RFC 791"),
    (Ipv4Addr::new(10, 0, 0, 0), 8, "private-use, RFC 1918"),
    (Ipv4Addr::new(100, 64, 0, 0), 10, "shared CGNAT, RFC 6598"),
    (Ipv4Addr::new(127, 0, 0, 0), 8, "loopback, RFC 1122"),
    (Ipv4Addr::new(169, 254, 0, 0), 16, "link-local, RFC 3927"),
    (
        Ipv4Addr::new(168, 63, 129, 16),
        32,
        "Azure platform services, WireServer",
    ),
    (Ipv4Addr::new(172, 16, 0, 0), 12, "private-use, RFC 1918"),
    (
        Ipv4Addr::new(192, 0, 0, 0),
        24,
        "IETF protocol assignments, RFC 6890",
    ),
    (Ipv4Addr::new(192, 0, 2, 0), 24, "TEST-NET-1, RFC 5737"),
    (
        Ipv4Addr::new(192, 88, 99, 0),
        24,
        "6to4 relay anycast, RFC 7526",
    ),
    (Ipv4Addr::new(192, 168, 0, 0), 16, "private-use, RFC 1918"),
    (Ipv4Addr::new(198, 18, 0, 0), 15, "benchmarking, RFC 2544"),
    (Ipv4Addr::new(198, 51, 100, 0), 24, "TEST-NET-2, RFC 5737"),
    (Ipv4Addr::new(203, 0, 113, 0), 24, "TEST-NET-3, RFC 5737"),
    (Ipv4Addr::new(224, 0, 0, 0), 4, "multicast, RFC 5771"),
    (
        Ipv4Addr::new(240, 0, 0, 0),
        4,
        "reserved and broadcast, RFC 1112 and RFC 919",
    ),
];

/// IPv6 ranges the IANA special-purpose registry marks not globally reachable, plus multicast and
/// the deprecated site-local range. `2001::/23` is refused whole, Teredo and its few global anycast
/// assignments included.
pub(crate) const NOT_PUBLIC_V6: [(Ipv6Addr, u32, &str); 13] = [
    (Ipv6Addr::UNSPECIFIED, 128, "unspecified, RFC 4291"),
    (Ipv6Addr::LOCALHOST, 128, "loopback, RFC 4291"),
    (
        Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0),
        48,
        "local-use NAT64, RFC 8215",
    ),
    (
        Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0),
        64,
        "discard-only, RFC 6666",
    ),
    (
        Ipv6Addr::new(0x100, 0, 0, 1, 0, 0, 0, 0),
        64,
        "dummy prefix, RFC 9780",
    ),
    (
        Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0),
        23,
        "IETF protocol assignments, RFC 2928",
    ),
    (
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
        32,
        "documentation, RFC 3849",
    ),
    (
        Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0),
        20,
        "documentation, RFC 9637",
    ),
    (
        Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0),
        16,
        "SRv6 SIDs, RFC 9602",
    ),
    (
        Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),
        7,
        "unique local, RFC 4193",
    ),
    (
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
        10,
        "link-local, RFC 4291",
    ),
    (
        Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0),
        10,
        "site-local, RFC 3879",
    ),
    (
        Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
        8,
        "multicast, RFC 4291",
    ),
];

/// Whether `ip` is a public unicast address that any host on the internet could reach.
///
/// Refuses every range the IANA IPv4 and IPv6 special-purpose registries mark not globally
/// reachable, multicast, and IPv6 outside `2000::/3`, the only range assigned as global unicast. An
/// IPv6 address that embeds an IPv4 one is judged by it: IPv4-mapped `::ffff:0:0/96` and
/// IPv4-compatible `::/96` (RFC 4291), NAT64 `64:ff9b::/96` (RFC 6052) and 6to4 `2002::/16`
/// (RFC 3056).
///
/// It refuses `192.0.0.0/24` and `2001::/23` whole, so a few addresses IANA lists as globally
/// reachable inside them are refused too, among them the anycast `192.0.0.9`, `192.0.0.10` and
/// the AS112 `2001:4:112::/48`. The other AS112 ranges stay public.
///
/// It judges the number, not the route: an internal service on public address space, or a NAT64
/// gateway on an organization's own prefix, passes. Block those with egress rules where the
/// session runs.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let bits = u32::from(ip);
    !NOT_PUBLIC_V4.iter().any(|&(first, prefix, _)| {
        let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
        bits & mask == u32::from(first)
    })
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let bits = u128::from(ip);
    let inside = |first: Ipv6Addr, prefix: u32| {
        let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
        bits & mask == u128::from(first)
    };
    if NOT_PUBLIC_V6
        .iter()
        .any(|&(first, prefix, _)| inside(first, prefix))
    {
        return false;
    }
    let [_, _, six_a, six_b, six_c, six_d, .., a, b, c, d] = ip.octets();
    if inside(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96)
        || inside(Ipv6Addr::UNSPECIFIED, 96)
        || inside(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96)
    {
        return is_public_v4(Ipv4Addr::new(a, b, c, d));
    }
    if inside(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16) {
        return is_public_v4(Ipv4Addr::new(six_a, six_b, six_c, six_d));
    }
    inside(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3)
}

impl PrivateAddresses {
    /// The addresses a direct connection to `origin` may dial: every one it resolves to, or under
    /// [`Block`](Self::Block) only the public ones.
    pub(crate) async fn dialable(self, origin: &Origin) -> Result<Vec<SocketAddr>, Error> {
        let resolved = resolve(origin).await?;
        self.keep(&origin.host, resolved)
    }

    /// Checks `origin` before a proxy tunnels to it: under [`Block`](Self::Block), every address
    /// it resolves to here must be public, since the proxy picks which one it dials.
    pub(crate) async fn check_tunnel(self, origin: &Origin) -> Result<(), Error> {
        if self == Self::Allow {
            return Ok(());
        }
        let resolved = resolve(origin).await?;
        if resolved.iter().all(|address| is_public(address.ip())) {
            Ok(())
        } else {
            Err(refused(&origin.host))
        }
    }

    pub(crate) fn keep(
        self,
        host: &str,
        resolved: Vec<SocketAddr>,
    ) -> Result<Vec<SocketAddr>, Error> {
        if self == Self::Allow {
            return Ok(resolved);
        }
        let kept: Vec<SocketAddr> = resolved
            .into_iter()
            .filter(|address| is_public(address.ip()))
            .collect();
        if kept.is_empty() {
            return Err(refused(host));
        }
        Ok(kept)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct DirectPolicy {
    pub(crate) host: fn(&str) -> bool,
    pub(crate) address: fn(IpAddr) -> bool,
}

impl DirectPolicy {
    pub(crate) async fn check(self, origin: &Origin) -> Result<Vec<SocketAddr>, Error> {
        if !(self.host)(&origin.host) {
            return Err(refused(&origin.host));
        }
        let addresses = resolve(origin).await?;
        if addresses
            .iter()
            .any(|peer| !(self.address)(peer.ip()) || !is_public(peer.ip()))
        {
            return Err(refused(&origin.host));
        }
        Ok(addresses)
    }
}

async fn resolve(origin: &Origin) -> Result<Vec<SocketAddr>, Error> {
    let resolved: Vec<SocketAddr> = lookup_host((origin.host.as_str(), origin.port))
        .await?
        .collect();
    if resolved.is_empty() {
        let reason = format!("{} resolves to no address", origin.host);
        return Err(io::Error::new(io::ErrorKind::NotFound, reason).into());
    }
    Ok(resolved)
}

fn refused(host: &str) -> Error {
    Error::PrivateAddress {
        host: host.to_owned(),
        via: None,
    }
}

#[cfg(test)]
mod tests;
