//! One HTTP/2 connection per origin, shared by every request to it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use twinr_h2::Client;
use url::{Host, Url};

use crate::error::Error;

/// Where a request goes: the key its connection is pooled under. A session has one proxy for
/// life, so the proxy is part of every key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Origin {
    /// The host as TLS verifies it: a DNS name, or an IP address without brackets.
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl Origin {
    pub(crate) fn of(url: &Url) -> Result<Self, Error> {
        if url.scheme() != "https" {
            return Err(Error::UnsupportedScheme(url.to_string()));
        }
        let host = match url.host() {
            Some(Host::Domain(name)) => name.to_owned(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => return Err(Error::InvalidUrl(format!("{url} has no host"))),
        };
        let port = url.port_or_known_default().unwrap_or(443);
        Ok(Self { host, port })
    }

    /// `host:port`, with an IPv6 address in brackets, as `CONNECT` names it.
    pub(crate) fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// One origin's connection, if any. Lock it to use the connection or to replace it.
pub(crate) type Slot = Arc<tokio::sync::Mutex<Option<Client>>>;

/// The connection to each origin.
///
/// Requests to an origin wait on its slot while one of them dials, so any number of concurrent
/// requests open one connection. A connection the peer closed, with GOAWAY or by failing, is
/// replaced by the next request.
#[derive(Debug, Default)]
pub(crate) struct Pool {
    slots: Mutex<HashMap<Origin, Slot>>,
}

impl Pool {
    pub(crate) fn slot(&self, origin: &Origin) -> Slot {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(slots.entry(origin.clone()).or_default())
    }
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::Origin;
    use crate::Error;

    fn origin(text: &str) -> Result<Origin, Error> {
        Origin::of(&Url::parse(text).unwrap())
    }

    #[test]
    fn origins_carry_the_verified_host_and_port() {
        let named = origin("https://Example.COM/path?q").unwrap();
        assert_eq!((named.host.as_str(), named.port), ("example.com", 443));
        let v6 = origin("https://[::1]:8443/").unwrap();
        assert_eq!(
            (v6.host.as_str(), v6.authority()),
            ("::1", "[::1]:8443".to_owned())
        );
        assert!(matches!(
            origin("http://example.com/"),
            Err(Error::UnsupportedScheme(_))
        ));
    }
}
