use bytes::Bytes;
use twinr_h2::Field;
use url::Url;

use crate::error::Error;
use crate::navigation::Hop;
use crate::upload::Upload;
pub use policy::RedirectPolicy;
pub(crate) use policy::Redirects;
use policy::is_sensitive;

const BODY_HEADERS: [&str; 6] = [
    "content-type",
    "content-length",
    "content-encoding",
    "content-language",
    "content-location",
    "origin",
];

/// Chrome sends a full referrer of at most 4096 bytes; a longer one is cut to its origin.
const MAX_REFERRER: usize = 4096;

/// How much of a page's URL its requests give away in `referer`, by the names of the Referrer
/// Policy standard. "Downgrade" is a request from `https` to `http`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ReferrerPolicy {
    /// Nothing.
    NoReferrer,
    /// The whole URL, but nothing on a downgrade.
    NoReferrerWhenDowngrade,
    /// The origin alone.
    Origin,
    /// The whole URL to the page's own origin, and the origin alone to any other.
    OriginWhenCrossOrigin,
    /// The whole URL to the page's own origin, and nothing to any other.
    SameOrigin,
    /// The origin alone, but nothing on a downgrade.
    StrictOrigin,
    /// [`OriginWhenCrossOrigin`](Self::OriginWhenCrossOrigin), but nothing on a downgrade.
    #[default]
    StrictOriginWhenCrossOrigin,
    /// The whole URL, whatever the target.
    UnsafeUrl,
}

/// The hop a response to `hop` redirects to, or `None` when a browser would show it: any status
/// but 301, 302, 303, 307 and 308, or one without `location`; or when `policy` does not follow it.
///
/// 301 and 302 turn `POST` into `GET`, and 303 everything but `GET` and `HEAD`, dropping the body,
/// its headers and `origin`; 307 and 308 keep them, to another origin too, as the Fetch standard
/// does. A `location` without a fragment keeps the current one. Leaving the origin turns `origin`
/// into `null` and drops `authorization`, as Chromium's `RedirectUtil::UpdateHttpRequest` and the
/// Fetch standard do, and with it `cookie`, `proxy-authorization` and every header in
/// `redirects.sensitive`.
pub(crate) fn next(
    hop: &Hop,
    status: u16,
    response: &[Field],
    redirects: &Redirects<'_>,
) -> Result<Option<Hop>, Error> {
    let Redirects { policy, sensitive } = *redirects;
    if policy == RedirectPolicy::Manual || !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Ok(None);
    }
    let Some(location) = response.iter().find(|field| field.name == "location") else {
        return Ok(None);
    };
    let location = String::from_utf8_lossy(&location.value);
    let mut url = hop
        .url
        .join(&location)
        .map_err(|error| Error::InvalidUrl(format!("a redirect's location: {error}")))?;
    if url.fragment().is_none() {
        url.set_fragment(hop.url.fragment());
    }
    let drops_body = match status {
        301 | 302 => hop.method == "POST",
        303 => !matches!(hop.method.as_str(), "GET" | "HEAD"),
        _ => false,
    };
    let leaves_origin = url.origin() != hop.url.origin();
    if leaves_origin && policy == RedirectPolicy::SameOrigin {
        return Ok(None);
    }
    let spent = |upload: &Upload| {
        let again = !drops_body || upload.len.is_none() && status != 303;
        again && upload.is_spent()
    };
    if hop.upload.as_ref().is_some_and(spent) {
        return Err(Error::UploadSpent);
    }
    let mut headers = hop.headers.clone();
    headers.retain(|field| {
        let body_header = BODY_HEADERS.iter().any(|name| field.name == *name);
        !((drops_body && body_header) || (leaves_origin && is_sensitive(field, sensitive)))
    });
    for origin in headers
        .iter_mut()
        .filter(|field| field.name == "origin" && leaves_origin)
    {
        origin.value = Bytes::from_static(b"null");
    }
    Ok(Some(Hop {
        method: if drops_body {
            "GET".to_owned()
        } else {
            hop.method.clone()
        },
        url,
        headers,
        body: if drops_body {
            Bytes::new()
        } else {
            hop.body.clone()
        },
        upload: hop.upload.clone().filter(|_| !drops_body),
    }))
}

impl ReferrerPolicy {
    /// The policy a response's `referrer-policy` sets: its last token that names one.
    pub(crate) fn from_headers(headers: &[Field]) -> Option<Self> {
        headers
            .iter()
            .filter(|field| field.name == "referrer-policy")
            .filter_map(|field| std::str::from_utf8(&field.value).ok())
            .flat_map(|value| value.split(','))
            .filter_map(|token| Self::from_name(token.trim()))
            .last()
    }

    /// The policy `name` stands for in an element's `referrerpolicy` or the `referrerPolicy` of a
    /// `fetch()`, in any case, such as `no-referrer`. `None` for an empty or unknown name, which
    /// leaves the page's policy in force.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "no-referrer" => Some(Self::NoReferrer),
            "no-referrer-when-downgrade" => Some(Self::NoReferrerWhenDowngrade),
            "origin" => Some(Self::Origin),
            "origin-when-cross-origin" => Some(Self::OriginWhenCrossOrigin),
            "same-origin" => Some(Self::SameOrigin),
            "strict-origin" => Some(Self::StrictOrigin),
            "strict-origin-when-cross-origin" => Some(Self::StrictOriginWhenCrossOrigin),
            "unsafe-url" => Some(Self::UnsafeUrl),
            _ => None,
        }
    }

    pub(crate) fn referer(self, referrer: &Url, target: &Url) -> Option<String> {
        let origin = referrer.origin();
        if !origin.is_tuple() {
            return None;
        }
        let origin_only = format!("{}/", origin.ascii_serialization());
        let mut full = referrer.clone();
        full.set_fragment(None);
        full.set_username("").ok();
        full.set_password(None).ok();
        let full = if full.as_str().len() > MAX_REFERRER {
            origin_only.clone()
        } else {
            full.to_string()
        };
        let same_origin = origin == target.origin();
        let downgrade = referrer.scheme() == "https" && target.scheme() != "https";
        match self {
            Self::NoReferrer => None,
            Self::NoReferrerWhenDowngrade => (!downgrade).then_some(full),
            Self::Origin => Some(origin_only),
            Self::OriginWhenCrossOrigin => Some(if same_origin { full } else { origin_only }),
            Self::SameOrigin => same_origin.then_some(full),
            Self::StrictOriginWhenCrossOrigin if same_origin => Some(full),
            Self::StrictOrigin | Self::StrictOriginWhenCrossOrigin => {
                (!downgrade).then_some(origin_only)
            }
            Self::UnsafeUrl => Some(full),
        }
    }
}

mod policy;
#[cfg(test)]
mod properties;

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use twinr_h2::Field;
    use url::Url;

    use super::ReferrerPolicy::{self, NoReferrer, Origin, SameOrigin, UnsafeUrl};
    use crate::navigation::Hop;

    fn redirect((status, location, method): (u16, &str, &str)) -> String {
        let hop = Hop {
            method: method.to_owned(),
            url: Url::parse("https://example.com/a/b#top").unwrap(),
            headers: [
                "origin: https://example.com",
                "content-type: text/plain",
                "authorization: x",
            ]
            .map(|line| line.split_once(": ").unwrap())
            .map(|(name, value)| Field::new(name, value))
            .to_vec(),
            body: Bytes::from_static(b"x"),
            upload: None,
        };
        let headers = [Field::new("location", location.to_owned())];
        let follow = super::Redirects {
            policy: super::RedirectPolicy::Follow,
            sensitive: &[],
        };
        let Some(next) = super::next(&hop, status, &headers, &follow).unwrap() else {
            return format!("{status} {method} stays\n");
        };
        let sent: Vec<String> = next
            .headers
            .iter()
            .map(|field| format!("{field:?}"))
            .collect();
        let body = next.body.len();
        format!(
            "{status} {method} -> {} {} [{}] {body}\n",
            next.method,
            next.url,
            sent.join(", ")
        )
    }

    #[test]
    fn methods_bodies_and_headers_change_the_way_fetch_says() {
        let redirects: String = [
            (302, "/c", "POST"),
            (301, "c", "PUT"),
            (303, "/c", "PUT"),
            (303, "/c", "HEAD"),
            (308, "/c#end", "POST"),
            (307, "https://b.example/", "POST"),
            (302, "https://b.example/", "POST"),
            (200, "/c", "GET"),
            (304, "/c", "GET"),
        ]
        .map(redirect)
        .concat();
        let kept = "origin: https://example.com, content-type: text/plain, authorization: x";
        let expected = format!(
            "\
302 POST -> GET https://example.com/c#top [authorization: x] 0
301 PUT -> PUT https://example.com/a/c#top [{kept}] 1
303 PUT -> GET https://example.com/c#top [authorization: x] 0
303 HEAD -> HEAD https://example.com/c#top [{kept}] 1
308 POST -> POST https://example.com/c#end [{kept}] 1
307 POST -> POST https://b.example/#top [origin: null, content-type: text/plain] 1
302 POST -> GET https://b.example/#top [] 0
200 GET stays
304 GET stays
"
        );
        assert_eq!(redirects, expected);
    }

    #[test]
    fn policies_trim_or_drop_the_referrer() {
        let from = Url::parse("https://user:pw@a.example/p?q=1#frag").unwrap();
        let (full, origin) = (Some("https://a.example/p?q=1"), Some("https://a.example/"));
        let (same, cross) = ("https://a.example/next", "https://b.example/");
        for (policy, to, expected) in [
            (ReferrerPolicy::default(), same, full),
            (ReferrerPolicy::default(), cross, origin),
            (ReferrerPolicy::default(), "http://a.example/", None),
            (NoReferrer, same, None),
            (Origin, same, origin),
            (SameOrigin, cross, None),
            (UnsafeUrl, cross, full),
        ] {
            let sent = policy.referer(&from, &Url::parse(to).unwrap());
            assert_eq!(sent.as_deref(), expected, "{policy:?} {to}");
        }
        let named = |value: &str| {
            ReferrerPolicy::from_headers(&[Field::new("referrer-policy", value.to_owned())])
        };
        assert_eq!(named("unsafe-url, bogus, No-Referrer"), Some(NoReferrer));
        assert_eq!(named("bogus"), None);
    }
}
