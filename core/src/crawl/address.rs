use serde::{Deserialize, Serialize};
use url::Url;

use crate::site::registrable;

/// Which URLs a crawl follows, judged against its seeds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    /// URLs on a seed's site: its registrable domain and every subdomain, such as `shop.com`
    /// and `www.shop.com` for `https://shop.com/`, over either scheme. A host with no registrable
    /// domain, such as an IP address, is its own site. The default.
    #[default]
    Site,
    /// URLs on a seed's exact host, over either scheme and on any port.
    Host,
    /// URLs that, normalized as the crawl keys them, start with this one, such as
    /// `https://shop.com/blog/`.
    Prefix(String),
}

impl Scope {
    /// Whether `url`, already normalized, is inside the scope of any of `seeds`.
    pub(crate) fn holds(&self, seeds: &[Url], url: &Url) -> bool {
        let Some(host) = url.host_str() else {
            return false;
        };
        match self {
            Self::Site => seeds
                .iter()
                .filter_map(Url::host_str)
                .any(|seed| site(seed) == site(host)),
            Self::Host => seeds.iter().any(|seed| seed.host_str() == Some(host)),
            Self::Prefix(prefix) => url.as_str().starts_with(prefix.as_str()),
        }
    }
}

fn site(host: &str) -> &str {
    registrable(host).unwrap_or(host)
}

/// `url` as the crawl keys it, or `None` unless it is `http` or `https` with a host. The
/// fragment goes, a percent-escape of an unreserved character is decoded and every other
/// escape's hex is uppercased, in the path and the query. Parsing already lowercased the scheme
/// and host, dropped the scheme's default port and resolved dot segments. Query parameters keep
/// their order: `?b=1&a=2` and `?a=2&b=1` may be different pages.
pub(crate) fn normalize(mut url: Url) -> Option<Url> {
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    url.set_fragment(None);
    let path = escapes(url.path());
    url.set_path(&path);
    if let Some(query) = url.query().map(escapes) {
        url.set_query(Some(&query));
    }
    Some(url)
}

/// `text` with percent-escapes of unreserved characters decoded and every other escape in
/// uppercase hex.
pub(crate) fn escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut bytes = text.as_bytes().iter();
    while let Some(&byte) = bytes.next() {
        let escaped = (byte == b'%')
            .then(|| bytes.as_slice().get(..2))
            .flatten()
            .and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok());
        match escaped {
            Some(decoded) if decoded.is_ascii_alphanumeric() || b"-._~".contains(&decoded) => {
                out.push(char::from(decoded));
                bytes.nth(1);
            }
            Some(decoded) => {
                out.extend(['%', hex(decoded >> 4), hex(decoded & 0xF)]);
                bytes.nth(1);
            }
            None => out.push(char::from(byte)),
        }
    }
    out
}

fn hex(nibble: u8) -> char {
    let digit = char::from_digit(u32::from(nibble), 16).unwrap_or('0');
    digit.to_ascii_uppercase()
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::{Scope, normalize};

    fn normal(url: &str) -> String {
        normalize(Url::parse(url).unwrap()).unwrap().to_string()
    }

    #[test]
    fn normalization_drops_fragments_ports_and_needless_escapes_but_keeps_query_order() {
        for (given, normalized) in [
            (
                "HTTPS://Shop.COM:443/a/./b/../c#top",
                "https://shop.com/a/c",
            ),
            ("http://shop.com:80", "http://shop.com/"),
            ("https://shop.com:8443/", "https://shop.com:8443/"),
            (
                "https://shop.com/%7euser/%41%2f%2a",
                "https://shop.com/~user/A%2F%2A",
            ),
            (
                "https://shop.com/p?b=1&a=%3d&a=2",
                "https://shop.com/p?b=1&a=%3D&a=2",
            ),
            (
                "https://shop.com/caf%c3%a9?q=%zz",
                "https://shop.com/caf%C3%A9?q=%zz",
            ),
        ] {
            assert_eq!(normal(given), normalized, "{given}");
        }
        for refused in [
            "mailto:a@shop.com",
            "javascript:void(0)",
            "data:,x",
            "ftp://shop.com/",
        ] {
            assert!(
                normalize(Url::parse(refused).unwrap()).is_none(),
                "{refused}"
            );
        }
    }

    #[test]
    fn scopes_hold_a_site_a_host_or_a_prefix() {
        let seeds = [Url::parse("https://www.shop.co.uk/").unwrap()];
        let holds = |scope: &Scope, url: &str| scope.holds(&seeds, &Url::parse(url).unwrap());
        let blog = Scope::Prefix("https://www.shop.co.uk/blog/".to_owned());
        for (url, site, host, prefix) in [
            ("https://www.shop.co.uk/x", true, true, false),
            ("http://www.shop.co.uk:8080/x", true, true, false),
            ("https://cdn.shop.co.uk/x", true, false, false),
            ("https://www.shop.co.uk/blog/post", true, true, true),
            ("https://other.co.uk/", false, false, false),
            ("https://co.uk/", false, false, false),
        ] {
            assert_eq!(holds(&Scope::Site, url), site, "site {url}");
            assert_eq!(holds(&Scope::Host, url), host, "host {url}");
            assert_eq!(holds(&blog, url), prefix, "prefix {url}");
        }
        let ip = [Url::parse("http://127.0.0.1:8080/").unwrap()];
        let other = Url::parse("http://127.0.0.2/").unwrap();
        assert!(!Scope::Site.holds(&ip, &other));
    }
}
