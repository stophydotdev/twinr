use std::fmt;

use url::{Host, Origin, Url};

use crate::error::Error;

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

/// An open page, or the page of a frame in one.
#[derive(Clone)]
pub(crate) struct Document {
    pub(crate) url: Url,
    pub(crate) within: Ancestors,
}

impl fmt::Debug for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Document")
            .field("origin", &shown(&self.url))
            .field("within", &self.within)
            .finish()
    }
}

/// What `Debug` shows of `url`: its origin, since the rest may carry credentials or tokens.
pub(crate) fn shown(url: &Url) -> String {
    url.origin().ascii_serialization()
}

impl Document {
    /// A page of its own, in no frame.
    pub(crate) fn top(url: Url) -> Self {
        let within = Ancestors {
            top: url.origin(),
            relation: Relation::SameOrigin,
            secure: url.scheme() == "https",
        };
        Self { url, within }
    }

    /// The page of a frame whose parent is `within`.
    pub(crate) fn framed(url: Url, within: &Ancestors) -> Self {
        let within = Ancestors {
            top: within.top.clone(),
            relation: within.relation(&url),
            secure: within.secure || url.scheme() == "https",
        };
        Self { url, within }
    }
}

/// A page and those it is framed in, as Chromium's `SiteForCookies` sums them up.
#[derive(Clone, Debug)]
pub(crate) struct Ancestors {
    pub(crate) top: Origin,
    /// The least related of them to the top one.
    relation: Relation,
    /// Whether any of them is on `https`.
    secure: bool,
}

impl Ancestors {
    /// How `url` and all of these relate to the top page: a request to it is a third party's when
    /// that is [`Relation::CrossSite`].
    pub(crate) fn relation(&self, url: &Url) -> Relation {
        self.relation.widen(self.top_relation(url))
    }

    pub(crate) fn top_relation(&self, url: &Url) -> Relation {
        Relation::between(&self.top, url)
    }

    /// The site of the top page, which divides what Chrome remembers for a site.
    pub(crate) fn top_site(&self) -> String {
        schemeful_site(&self.top).unwrap_or_else(|| self.top.ascii_serialization())
    }

    /// Refuses mixed content, as Chrome does: a page on `https`, or in one, requests nothing over
    /// plain `http` but from a loopback host.
    pub(crate) fn check_target(&self, url: &Url) -> Result<(), Error> {
        if self.secure && !is_trustworthy(url) {
            let reason = "a page on https cannot request http://".to_owned();
            return Err(Error::Conflict(reason));
        }
        Ok(())
    }
}

/// The site of `origin` with its scheme, such as `https://example.co.uk`, as Chromium's
/// `SchemefulSite` writes one; `None` for an opaque origin.
pub(crate) fn schemeful_site(origin: &Origin) -> Option<String> {
    let (scheme, host) = site(origin)?;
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
