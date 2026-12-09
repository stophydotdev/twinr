//! Sites: a scheme and a registrable domain, the unit `SameSite` cookies and `sec-fetch-site`
//! compare, read from the public suffix list.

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

/// How a request's initiator relates to its URL, the value of `sec-fetch-site`. Later variants
/// are further apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Relation {
    SameOrigin,
    SameSite,
    CrossSite,
}

impl Relation {
    /// How `initiator` relates to `url`. An opaque initiator is cross-site to everything.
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

    /// The `sec-fetch-site` value.
    pub(crate) const fn header(self) -> &'static str {
        match self {
            Self::SameOrigin => "same-origin",
            Self::SameSite => "same-site",
            Self::CrossSite => "cross-site",
        }
    }
}

/// The schemeful site of `origin`: its scheme and registrable domain, or its whole host when it
/// has none. `None` for an opaque origin.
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
        let relation = |from: &str, to: &str| {
            let from = Url::parse(from).unwrap().origin();
            Relation::between(&from, &Url::parse(to).unwrap())
        };
        let page = "https://www.example.com/page";
        assert_eq!(
            relation(page, "https://www.example.com/x"),
            Relation::SameOrigin
        );
        assert_eq!(
            relation(page, "https://shop.example.com/"),
            Relation::SameSite
        );
        assert_eq!(
            relation(page, "https://www.example.com:8443/"),
            Relation::SameSite
        );
        assert_eq!(relation(page, "https://example.org/"), Relation::CrossSite);
        assert_eq!(
            relation("http://www.example.com/", page),
            Relation::CrossSite
        );
        assert_eq!(
            relation("https://a.github.io/", "https://b.github.io/"),
            Relation::CrossSite
        );
        assert_eq!(relation("data:,x", page), Relation::CrossSite);
    }
}
