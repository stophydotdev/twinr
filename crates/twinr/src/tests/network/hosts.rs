use std::net::{IpAddr, Ipv4Addr};

use crate::tests::server::Server;
use crate::{Cookie, Priority, SameSite, Session};

/// Three hosts, each of another site.
pub(super) const HOSTS: [&str; 3] = ["a.example.com", "b.example.org", "c.example.net"];

/// The letter the recordings write `host` as.
pub(super) fn letter(host: &str) -> &str {
    host.split('.').next().unwrap()
}

/// A Chrome session whose three hosts are `server`, with a cookie of each `SameSite` for each.
pub(super) fn session(server: &Server, secure: bool) -> Session {
    let here = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let builder = server.chrome();
    let hosts = HOSTS.into_iter();
    let session = hosts.fold(builder, |builder, host| builder.resolve(host, here));
    let session = session.build().unwrap();
    let sites: &[(&str, SameSite)] = if secure {
        &[
            ("N", SameSite::None),
            ("L", SameSite::Lax),
            ("S", SameSite::Strict),
        ]
    } else {
        &[("L", SameSite::Lax)]
    };
    for host in HOSTS {
        let cookie = |(name, same_site): &(&str, SameSite)| Cookie {
            name: format!("{}{name}", letter(host)),
            value: "1".to_owned(),
            domain: host.to_owned(),
            path: "/".to_owned(),
            expires: -1.0,
            http_only: false,
            secure,
            same_site: Some(*same_site),
            priority: Priority::Medium,
            partition_key: None,
        };
        session.import_cookies(sites.iter().map(cookie)).unwrap();
    }
    session
}
