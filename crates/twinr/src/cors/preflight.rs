use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use twinr_h2::Field;
use url::{Position, Url};

use super::{CorsError, check, joined, names};
use crate::navigation::Hop;

/// How long an answer without a usable `access-control-max-age` holds, and the longest any does.
const DEFAULT_AGE: Duration = Duration::from_secs(5);
const MAX_AGE: u64 = 2 * 60 * 60;
/// Chromium's `PreflightCache` limits, and one of twinr's own: the bytes one answer may list, which
/// Chromium does not bound.
const MAX_URL: usize = 1024;
const MAX_PER_SITE: usize = 32;
const PURGED_PER_SITE: usize = 4;
pub(super) const MAX_SITES: usize = 128;
const MAX_LISTED: usize = 4096;

/// Headers a page cannot set, which the browser adds without asking for leave.
const FORBIDDEN: [&str; 21] = [
    "accept-charset",
    "accept-encoding",
    "access-control-request-headers",
    "access-control-request-method",
    "connection",
    "content-length",
    "cookie",
    "cookie2",
    "date",
    "dnt",
    "expect",
    "host",
    "keep-alive",
    "origin",
    "referer",
    "set-cookie",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "via",
];
/// Headers of the persona's identity, which the browser sends for itself.
const IDENTITY: [&str; 2] = ["priority", "user-agent"];

/// What a request to another origin needs its server's leave for: its method, and the headers CORS
/// does not list as safe, sorted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ask {
    method: String,
    pub(super) headers: Vec<String>,
}

impl Ask {
    /// What `hop` needs leave for, or `None` when it needs no preflight, by Chromium's
    /// `NeedsPreflight` and `CorsUnsafeNotForbiddenRequestHeaderNames`.
    pub(crate) fn of(hop: &Hop) -> Option<Self> {
        let set = hop.headers.iter().map(|field| {
            let name = String::from_utf8_lossy(&field.name).to_ascii_lowercase();
            (name, &field.value[..])
        });
        let set: Vec<(String, &[u8])> = set.filter(|(name, _)| !is_browsers(name)).collect();
        let (safe, mut asked): (Vec<_>, Vec<_>) = set
            .into_iter()
            .partition(|(name, value)| is_safelisted(name, value));
        let safe_len: usize = safe.iter().map(|(_, value)| value.len()).sum();
        if safe_len > 1024 {
            asked.extend(safe);
        }
        let mut headers: Vec<String> = asked.into_iter().map(|(name, _)| name).collect();
        headers.sort_unstable();
        headers.dedup();
        let method = hop.method.clone();
        let upload = hop.upload.as_ref();
        let unsized_body = upload.is_some_and(|upload| upload.len.is_none());
        let needed = !is_simple(&method) || !headers.is_empty() || unsized_body;
        needed.then_some(Self { method, headers })
    }

    /// The `OPTIONS` that asks for it before `hop` goes out.
    pub(crate) fn preflight(&self, hop: &Hop) -> Hop {
        let mut headers = vec![Field::new(
            "access-control-request-method",
            self.method.clone(),
        )];
        if !self.headers.is_empty() {
            let names = self.headers.join(",");
            headers.push(Field::new("access-control-request-headers", names));
        }
        let referer = hop.headers.iter().filter(|field| field.name == "referer");
        headers.extend(referer.cloned());
        Hop {
            method: "OPTIONS".to_owned(),
            url: hop.url.clone(),
            headers,
            body: Bytes::new(),
            upload: None,
        }
    }
}

fn is_browsers(name: &str) -> bool {
    FORBIDDEN.contains(&name)
        || IDENTITY.contains(&name)
        || name.starts_with("sec-")
        || name.starts_with("proxy-")
}

fn is_simple(method: &str) -> bool {
    let simple = ["GET", "HEAD", "POST"];
    simple
        .iter()
        .any(|simple| simple.eq_ignore_ascii_case(method))
}

/// Whether a page may set the header `name`, in lowercase, to `value` without asking, as Chromium's
/// `cors::IsCorsSafelistedHeader` has it.
pub(crate) fn is_safelisted(name: &str, value: &[u8]) -> bool {
    let plain = || {
        value
            .iter()
            .all(|byte| (*byte >= 0x20 || *byte == b'\t') && !b"\"():<>?@[\\]{}\x7f".contains(byte))
    };
    let language = |byte: &u8| byte.is_ascii_alphanumeric() || b" *,-.;=".contains(byte);
    let number = |byte: &u8| byte.is_ascii_digit() || *byte == b'.';
    if value.len() > 128 {
        return false;
    }
    match name {
        "accept" => plain(),
        "accept-language" | "content-language" => value.iter().all(language),
        "content-type" => plain() && is_form_type(value),
        "range" => is_simple_range(value),
        "save-data" => value.eq_ignore_ascii_case(b"on"),
        "device-memory" | "dpr" | "downlink" | "width" | "viewport-width" | "rtt" => {
            !value.is_empty() && value.iter().all(number)
        }
        _ => false,
    }
}

fn is_form_type(value: &[u8]) -> bool {
    let value = String::from_utf8_lossy(value).to_ascii_lowercase();
    let essence = value.split(';').next().unwrap_or_default().trim();
    matches!(
        essence,
        "application/x-www-form-urlencoded" | "multipart/form-data" | "text/plain"
    )
}

/// Whether `value` is one range with a start, such as `bytes=0-499` or `bytes=500-`.
fn is_simple_range(value: &[u8]) -> bool {
    let range = std::str::from_utf8(value).ok();
    let range = range.and_then(|range| range.strip_prefix("bytes=")?.split_once('-'));
    let digits = |text: &str| {
        let whole = text.bytes().all(|byte| byte.is_ascii_digit());
        whole.then(|| text.parse::<i64>().ok()).flatten()
    };
    range.is_some_and(|(start, end)| {
        digits(start)
            .is_some_and(|start| end.is_empty() || digits(end).is_some_and(|end| end >= start))
    })
}

/// What a server's answer to a preflight gives leave for.
#[derive(Clone, Debug)]
pub(crate) struct Leave {
    includes: bool,
    methods: Vec<String>,
    headers: Vec<String>,
    until: Instant,
}

impl Leave {
    /// Reads the answer to a preflight that `origin` sent for a request that `includes`
    /// credentials, as Chromium's `PreflightResult` does.
    pub(crate) fn read(
        (status, headers): (u16, &[Field]),
        (origin, includes): (&str, bool),
        now: Instant,
    ) -> Result<Self, CorsError> {
        check(headers, origin, includes)?;
        if !(200..300).contains(&status) {
            return Err(CorsError::PreflightStatus(status));
        }
        let listed = |name| names(headers, name).ok_or(CorsError::InvalidList(name));
        let age = joined(headers, "access-control-max-age");
        let age = age.and_then(|age| age.parse::<i64>().ok());
        let age = age.map_or(DEFAULT_AGE, |age| {
            Duration::from_secs(u64::try_from(age).unwrap_or(0).min(MAX_AGE))
        });
        Ok(Self {
            includes,
            methods: listed("access-control-allow-methods")?,
            headers: listed("access-control-allow-headers")?,
            until: now + age,
        })
    }

    /// Whether it covers `ask` of a request that `includes` credentials. `*` covers everything, and
    /// nothing when it was given to a request with credentials.
    pub(crate) fn covers(&self, ask: &Ask, includes: bool) -> Result<(), CorsError> {
        if includes && !self.includes {
            return Err(CorsError::AllowCredentials);
        }
        let any = |list: &[String]| !self.includes && list.iter().any(|each| each == "*");
        let method = &ask.method;
        if !(is_simple(method) || self.methods.contains(method) || any(&self.methods)) {
            return Err(CorsError::Method(method.clone()));
        }
        let any = any(&self.headers);
        let covered = |name: &&String| {
            let mut listed = self.headers.iter();
            any || listed.any(|each| each.eq_ignore_ascii_case(name))
        };
        match ask.headers.iter().find(|name| !covered(name)) {
            Some(name) => Err(CorsError::Header(name.clone())),
            None => Ok(()),
        }
    }

    /// Whether it names `authorization` when `ask` has it: Chrome takes `*` for that once, but asks
    /// again the next time, as `kCorsNonWildcardRequestHeadersSupport` is off for the answer to a
    /// preflight and on for the cache.
    fn names_token(&self, ask: &Ask) -> bool {
        let named = |list: &[String]| {
            let mut names = list.iter();
            names.any(|name| name.eq_ignore_ascii_case("authorization"))
        };
        !named(&ask.headers) || named(&self.headers)
    }

    fn listed(&self) -> usize {
        let listed = self.methods.iter().chain(&self.headers);
        listed.map(String::len).sum()
    }
}

type Entries = HashMap<(String, String), Leave>;

/// The leave each origin's pages were given, by the site of the top page and then by origin and
/// URL, the site used last at the end: Chromium's `PreflightCache`.
#[derive(Debug, Default)]
pub(crate) struct Leaves(pub(super) Mutex<Vec<(String, Entries)>>);

impl Leaves {
    /// Whether a page of `origin` under `site` still has leave for `ask` at `url`. Leave that ran
    /// out or does not cover it is forgotten.
    pub(crate) fn cover(
        &self,
        (site, origin, url): (&str, &str, &Url),
        (ask, includes): (&Ask, bool),
        now: Instant,
    ) -> bool {
        let mut sites = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(at) = sites.iter().position(|(of, _)| of == site) else {
            return false;
        };
        let mut found = sites.remove(at);
        let key = (origin.to_owned(), spec(url).to_owned());
        let covers = |leave: &Leave| {
            leave.until > now && leave.covers(ask, includes).is_ok() && leave.names_token(ask)
        };
        let covered = found.1.get(&key).is_some_and(covers);
        if !covered {
            found.1.remove(&key);
        }
        if !found.1.is_empty() {
            sites.push(found);
        }
        covered
    }

    pub(crate) fn keep(&self, (site, origin, url): (&str, &str, &Url), leave: Leave, now: Instant) {
        if spec(url).len() >= MAX_URL || leave.listed() > MAX_LISTED {
            return;
        }
        let mut sites = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let at = sites.iter().position(|(of, _)| of == site);
        let mut found = at.map_or_else(|| (site.to_owned(), Entries::new()), |at| sites.remove(at));
        let entries = &mut found.1;
        let key = (origin.to_owned(), spec(url).to_owned());
        if entries.len() >= MAX_PER_SITE && !entries.contains_key(&key) {
            make_room(entries, now);
        }
        entries.insert(key, leave);
        sites.push(found);
        if sites.len() > MAX_SITES {
            sites.remove(0);
        }
    }
}

/// Drops what has run out, and some of what is left when that frees no place.
fn make_room(entries: &mut Entries, now: Instant) {
    entries.retain(|_, kept| kept.until > now);
    if entries.len() >= MAX_PER_SITE {
        let purged: Vec<_> = entries.keys().take(PURGED_PER_SITE).cloned().collect();
        for key in &purged {
            entries.remove(key);
        }
    }
}

fn spec(url: &Url) -> &str {
    &url[..Position::AfterQuery]
}
