use twinr_h2::Field;

use crate::response::values;

/// Headers a stored response goes without, as Chromium's `HttpResponseHeaders::Persist` leaves
/// them out: those of one connection, challenge or cookie.
const NEVER_KEPT: [&str; 14] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "www-authenticate",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "set-cookie",
    "set-cookie2",
    "clear-site-data",
    "strict-transport-security",
];

/// Headers a 304 never changes, Chromium's `kNonUpdatedHeaders` and
/// `kNonUpdatedHeaderPrefixes`.
const NEVER_UPDATED: [&str; 19] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "www-authenticate",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-location",
    "content-md5",
    "etag",
    "content-encoding",
    "content-range",
    "content-type",
    "content-length",
    "x-frame-options",
    "x-xss-protection",
];
const NEVER_UPDATED_PREFIXES: [&str; 2] = ["x-content-", "x-webkit-"];

/// `headers` as they are kept.
pub(super) fn kept(headers: &[Field]) -> Vec<Field> {
    let kept = headers.iter().filter(|field| !is(field, &NEVER_KEPT));
    kept.cloned().collect()
}

/// The `kept` headers with those of a 304 in place of the ones they name.
pub(super) fn updated(kept: &[Field], mut sent: Vec<Field>) -> Vec<Field> {
    sent.retain(|field| {
        let mut prefixes = NEVER_UPDATED_PREFIXES.iter();
        !is(field, &NEVER_UPDATED)
            && !prefixes.any(|prefix| field.name.starts_with(prefix.as_bytes()))
    });
    let replaced = |field: &&Field| sent.iter().any(|new| new.name == field.name);
    let old = kept.iter().filter(|field| !replaced(field));
    let mut headers: Vec<Field> = old.cloned().collect();
    headers.append(&mut sent);
    headers
}

/// The members of the list the header `name`, given in lowercase, makes up.
pub(super) fn listed<'a>(headers: &'a [Field], name: &str) -> impl Iterator<Item = &'a str> {
    let members = values(headers, name).flat_map(|value| value.split(','));
    members.map(str::trim).filter(|member| !member.is_empty())
}

/// Whether the list the header `name` makes up has `member`, in any case.
pub(super) fn lists(headers: &[Field], name: &str, member: &str) -> bool {
    listed(headers, name).any(|listed| listed.eq_ignore_ascii_case(member))
}

fn is(field: &Field, names: &[&str]) -> bool {
    names.iter().any(|name| field.name == name.as_bytes())
}
