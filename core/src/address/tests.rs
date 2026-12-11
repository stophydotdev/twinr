use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{NOT_PUBLIC_V4, NOT_PUBLIC_V6, PrivateAddresses, is_public};
use crate::Error;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn every_range_is_refused_from_its_first_to_its_last_address() {
    for (first, prefix, name) in NOT_PUBLIC_V4 {
        let hosts = u32::MAX.checked_shr(prefix).unwrap_or(0);
        assert_eq!(u32::from(first) & hosts, 0, "{name}");
        for edge in [first, Ipv4Addr::from_bits(u32::from(first) | hosts)] {
            assert!(!is_public(IpAddr::V4(edge)), "{edge} {name}");
        }
    }
    for (first, prefix, name) in NOT_PUBLIC_V6 {
        let hosts = u128::MAX.checked_shr(prefix).unwrap_or(0);
        assert_eq!(u128::from(first) & hosts, 0, "{name}");
        for edge in [first, Ipv6Addr::from_bits(u128::from(first) | hosts)] {
            assert!(!is_public(IpAddr::V6(edge)), "{edge} {name}");
        }
    }
}

#[test]
fn addresses_just_outside_each_range_are_public() {
    for text in [
        "1.0.0.0",
        "8.8.8.8",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "168.63.129.15",
        "168.63.129.17",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "191.255.255.255",
        "192.0.1.0",
        "192.0.3.0",
        "192.88.98.255",
        "192.88.100.0",
        "192.167.255.255",
        "192.169.0.0",
        "198.17.255.255",
        "198.20.0.0",
        "198.51.99.255",
        "198.51.101.0",
        "203.0.112.255",
        "203.0.114.0",
        "223.255.255.255",
        "2000::",
        "2001:200::",
        "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
        "2001:db9::",
        "2606:4700:4700::1111",
        "3fff:1000::",
        "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ] {
        assert!(is_public(ip(text)), "{text}");
    }
}

#[test]
fn ipv6_outside_global_unicast_is_refused() {
    for text in [
        "::2",
        "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "4000::",
        "5eff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "5f01::",
        "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        "64:ff9b::1:0:0:0",
        "::ffff:0:808:808",
    ] {
        assert!(!is_public(ip(text)), "{text}");
    }
}

#[test]
fn ipv6_that_embeds_ipv4_is_judged_by_it() {
    for (text, public) in [
        ("::ffff:8.8.8.8", true),
        ("::ffff:127.0.0.1", false),
        ("::ffff:169.254.169.254", false),
        ("::ffff:10.0.0.1", false),
        ("::8.8.8.8", true),
        ("::127.0.0.1", false),
        ("64:ff9b::8.8.8.8", true),
        ("64:ff9b::10.0.0.1", false),
        ("64:ff9b:1::8.8.8.8", false),
        ("2002:808:808::1", true),
        ("2002:7f00:1::", false),
        ("2002:a9fe:a9fe::1", false),
        ("2001:0:4136:e378:8000:63bf:3fff:fdd2", false),
    ] {
        assert_eq!(is_public(ip(text)), public, "{text}");
    }
}

#[test]
fn a_host_with_some_public_addresses_keeps_only_those() {
    let address = |text: &str| SocketAddr::new(ip(text), 443);
    let resolved = ["127.0.0.1", "8.8.8.8", "::1", "2606:4700:4700::1111"].map(address);
    let kept = PrivateAddresses::Block.keep("mixed.example", resolved.to_vec());
    let public = ["8.8.8.8", "2606:4700:4700::1111"].map(address);
    assert_eq!(kept.unwrap(), public);
    let allowed = PrivateAddresses::Allow.keep("mixed.example", resolved.to_vec());
    assert_eq!(allowed.unwrap(), resolved);
    let private = ["10.0.0.1", "fd00::1"].map(address).to_vec();
    let refused = PrivateAddresses::Block.keep("internal.example", private);
    assert!(
        matches!(&refused, Err(Error::PrivateAddress { host, via: None }) if host == "internal.example"),
        "{refused:?}"
    );
}
