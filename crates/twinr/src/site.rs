use url::{Host, Origin, Url};

/// The registrable domain of `host`: its public suffix and one label more, such as
/// `example.co.uk` for `www.example.co.uk`. `None` for a public suffix itself, an IP address, or
/// a host under a suffix the list does not know, as Chromium's `GetDomainAndRegistry` leaves out
/// unknown registries. Private suffixes such as `github.io` count, as they do for Chrome's cookies.
pub(crate) fn registrable(host: &str) -> Option<&str> {
    let domain = psl::domain(host.as_bytes())?;
    if !domain.suffix().is_known() {
        return None;
    }
    std::str::from_utf8(domain.trim().as_bytes()).ok()
}

/// Whether `url` is potentially trustworthy, as the Secure Contexts spec and Chrome's
/// `IsPotentiallyTrustworthy` judge it: `https`, or a loopback host, which `localhost` names.
/// Only such an origin is sent client hints, `sec-fetch-*` and `Secure` cookies.
pub(crate) fn is_trustworthy(url: &Url) -> bool {
    let loopback = match url.host() {
        Some(Host::Domain(name)) => {
            let name = name.strip_suffix('.').unwrap_or(name);
            name == "localhost" || name.ends_with(".localhost")
        }
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    url.scheme() == "https" || loopback
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Relation {
    SameOrigin,
    SameSite,
    CrossSite,
}

impl Relation {
    pub(crate) fn between(initiator: &Origin, url: &Url) -> Self {
        let target = url.origin();
        if !initiator.is_tuple() {
            Self::CrossSite
        } else if *initiator == target {
            Self::SameOrigin
        } else if site(initiator).is_some_and(|initiator| Some(initiator) == site(&target)) {
            Self::SameSite
        } else {
            Self::CrossSite
        }
    }

    /// The relation of a redirect chain: its least related hop, as Chromium's
    /// `SetSecFetchSiteHeader` takes the most cross-site URL of the chain.
    pub(crate) const fn widen(self, hop: Self) -> Self {
        match (self, hop) {
            (Self::CrossSite, _) | (_, Self::CrossSite) => Self::CrossSite,
            (Self::SameSite, _) | (_, Self::SameSite) => Self::SameSite,
            (Self::SameOrigin, Self::SameOrigin) => Self::SameOrigin,
        }
    }

    pub(crate) const fn header(self) -> &'static str {
        match self {
            Self::SameOrigin => "same-origin",
            Self::SameSite => "same-site",
            Self::CrossSite => "cross-site",
        }
    }
}

/// The site of `url` with its scheme, such as `https://example.co.uk`, as Chromium's
/// `SchemefulSite` writes one; `None` for an opaque origin.
pub(crate) fn schemeful_site(url: &Url) -> Option<String> {
    let origin = url.origin();
    let (scheme, host) = site(&origin)?;
    Some(format!("{scheme}://{host}"))
}

fn site(origin: &Origin) -> Option<(&str, String)> {
    let Origin::Tuple(scheme, host, _) = origin else {
        return None;
    };
    let host = match host {
        Host::Domain(name) => registrable(name).unwrap_or(name).to_owned(),
        Host::Ipv4(_) | Host::Ipv6(_) => host.to_string(),
    };
    Some((scheme.as_str(), host))
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::{Relation, registrable};

    #[test]
    fn registrable_domains_follow_the_public_suffix_list() {
        assert_eq!(registrable("www.example.co.uk"), Some("example.co.uk"));
        assert_eq!(registrable("a.b.example.com"), Some("example.com"));
        assert_eq!(registrable("alice.github.io"), Some("alice.github.io"));
        for none in [
            "co.uk",
            "com",
            "github.io",
            "localhost",
            "a.localhost",
            "127.0.0.1",
        ] {
            assert_eq!(registrable(none), None, "{none}");
        }
    }

    #[test]
    fn relations_compare_origins_then_schemeful_sites() {
        let page = "https://www.example.com/page";
        for (from, to, relation) in [
            (page, "https://www.example.com/x", Relation::SameOrigin),
            (page, "https://shop.example.com/", Relation::SameSite),
            (page, "https://www.example.com:8443/", Relation::SameSite),
            (page, "https://example.org/", Relation::CrossSite),
            ("http://www.example.com/", page, Relation::CrossSite),
            (
                "https://a.github.io/",
                "https://b.github.io/",
                Relation::CrossSite,
            ),
            ("data:,x", page, Relation::CrossSite),
        ] {
            let initiator = Url::parse(from).unwrap().origin();
            assert_eq!(
                Relation::between(&initiator, &Url::parse(to).unwrap()),
                relation,
                "{from} {to}"
            );
        }
    }
}
