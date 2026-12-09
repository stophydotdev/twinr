//! Referrer policies: what `referer` a redirect hop may still send.

use twinr_h2::Field;
use url::Url;

/// Chrome sends a full referrer of at most 4096 bytes; a longer one is cut to its origin.
const MAX_REFERRER: usize = 4096;

/// A referrer policy, from the Referrer Policy standard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ReferrerPolicy {
    NoReferrer,
    NoReferrerWhenDowngrade,
    Origin,
    OriginWhenCrossOrigin,
    SameOrigin,
    StrictOrigin,
    /// Chrome's default.
    #[default]
    StrictOriginWhenCrossOrigin,
    UnsafeUrl,
}

impl ReferrerPolicy {
    /// The policy a response's `referrer-policy` sets: its last token that names one, as the
    /// standard reads a list; `None` when it names none.
    pub(crate) fn from_headers(headers: &[Field]) -> Option<Self> {
        headers
            .iter()
            .filter(|field| field.name == "referrer-policy")
            .filter_map(|field| std::str::from_utf8(&field.value).ok())
            .flat_map(|value| value.split(','))
            .filter_map(|token| Self::parse(token.trim()))
            .last()
    }

    fn parse(token: &str) -> Option<Self> {
        let policy = match token.to_ascii_lowercase().as_str() {
            "no-referrer" => Self::NoReferrer,
            "no-referrer-when-downgrade" => Self::NoReferrerWhenDowngrade,
            "origin" => Self::Origin,
            "origin-when-cross-origin" => Self::OriginWhenCrossOrigin,
            "same-origin" => Self::SameOrigin,
            "strict-origin" => Self::StrictOrigin,
            "strict-origin-when-cross-origin" => Self::StrictOriginWhenCrossOrigin,
            "unsafe-url" => Self::UnsafeUrl,
            _ => return None,
        };
        Some(policy)
    }

    /// The `referer` a request to `target` sends for `referrer` under this policy, if any: the
    /// full URL without fragment or credentials, or only its origin.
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

#[cfg(test)]
mod tests {
    use twinr_h2::Field;
    use url::Url;

    use super::ReferrerPolicy;

    fn referer(policy: ReferrerPolicy, to: &str) -> Option<String> {
        let from = Url::parse("https://user:pw@a.example/p?q=1#frag").unwrap();
        policy.referer(&from, &Url::parse(to).unwrap())
    }

    #[test]
    fn policies_trim_or_drop_the_referrer() {
        use ReferrerPolicy::{
            NoReferrer, Origin, SameOrigin, StrictOriginWhenCrossOrigin, UnsafeUrl,
        };
        let full = Some("https://a.example/p?q=1".to_owned());
        let origin = Some("https://a.example/".to_owned());
        let same = "https://a.example/next";
        let cross = "https://b.example/";
        let downgrade = "http://a.example/";
        let default = ReferrerPolicy::default();
        assert_eq!(default, StrictOriginWhenCrossOrigin);
        assert_eq!(referer(default, same), full);
        assert_eq!(referer(default, cross), origin);
        assert_eq!(referer(default, downgrade), None);
        assert_eq!(referer(NoReferrer, same), None);
        assert_eq!(referer(Origin, same), origin);
        assert_eq!(referer(SameOrigin, cross), None);
        assert_eq!(referer(UnsafeUrl, cross), full);
    }

    #[test]
    fn the_last_policy_named_wins() {
        let policy = |value: &str| {
            ReferrerPolicy::from_headers(&[Field::new("referrer-policy", value.to_owned())])
        };
        assert_eq!(
            policy("unsafe-url, bogus, No-Referrer"),
            Some(ReferrerPolicy::NoReferrer)
        );
        assert_eq!(policy("bogus"), None);
        assert_eq!(ReferrerPolicy::from_headers(&[]), None);
    }
}
