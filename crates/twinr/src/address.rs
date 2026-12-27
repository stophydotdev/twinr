use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::error::Error;
use crate::pool::Origin;
use crate::resolver::Names;

/// Whether a session may connect to addresses that are not public: loopback, private networks,
/// link-local addresses such as the `169.254.169.254` cloud metadata service, and every other
/// range [`is_public`] refuses.
///
/// [`Block`](Self::Block) is the default, so a URL from an untrusted user cannot reach the
/// machine's own network. Each host is resolved, every address checked, and the connection dials
/// only an address that passed, so DNS that answers differently the second time cannot slip past.
/// The check runs on every connection, whether the addresses came from DNS, the
/// [`Resolver`](crate::Resolver)'s cache or a pin.
/// Every redirect hop is checked the same way. Through an `http://` or `https://` proxy the URL's host is
/// resolved locally, every address it has must be public, and `CONNECT` names one of those
/// addresses, not the host, so the proxy cannot resolve the name again to a private one; TLS's
/// server name and `Host` still name the host. A `socks5h://` proxy is used the same way.
/// Through a `socks5://` proxy the host is resolved locally and the
/// proxy is asked only for addresses that passed, as a direct connection dials them. Only
/// [`Allow`](Self::Allow), or [`SessionBuilder::name_to_proxy`](crate::SessionBuilder::name_to_proxy)
/// after the same check, gives a proxy the name. The proxy's own address is never checked, and
/// what a proxy does once it has the address is out of the session's hands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrivateAddresses {
    /// Refuse hosts that are not public with [`Error::PrivateAddress`].
    #[default]
    Block,
    /// Connect to any address, as for a server on the same machine or network.
    Allow,
    /// [`Block`](Self::Block), except a host pinned with
    /// [`SessionBuilder::resolve`](crate::SessionBuilder::resolve) dials its pinned addresses,
    /// private or not, as for a test server on loopback beside URLs from untrusted users. A
    /// redirect to a pinned host is allowed the same way; an IP literal never is.
    AllowPinned,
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
    /// The public addresses of `resolved`, or [`Error::PrivateAddress`] when it has none.
    pub(crate) fn public_only(
        host: &str,
        resolved: Vec<SocketAddr>,
    ) -> Result<Vec<SocketAddr>, Error> {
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
    pub(crate) async fn check(
        self,
        origin: &Origin,
        names: &Names,
    ) -> Result<Vec<SocketAddr>, Error> {
        if !(self.host)(&origin.host) {
            return Err(refused(&origin.host));
        }
        let addresses = names.resolve(origin).await?;
        if addresses
            .iter()
            .any(|peer| !(self.address)(peer.ip()) || !is_public(peer.ip()))
        {
            return Err(refused(&origin.host));
        }
        Ok(addresses)
    }
}

pub(crate) fn refused(host: &str) -> Error {
    Error::PrivateAddress {
        host: host.to_owned(),
        via: None,
    }
}

#[cfg(test)]
mod tests;
