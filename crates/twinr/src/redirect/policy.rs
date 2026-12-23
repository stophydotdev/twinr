use crate::h2::Field;

/// Which redirects a request follows, set for a session with
/// [`SessionBuilder::redirect_policy`](crate::SessionBuilder::redirect_policy) and for one request
/// with [`RequestBuilder::redirect_policy`](crate::RequestBuilder::redirect_policy).
///
/// A redirect not followed is the response: the `3xx` as the server sent it, its `set-cookie`
/// and `accept-ch` kept, and nothing sent to where it leads.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RedirectPolicy {
    /// Follow every redirect, up to [`max_redirects`](crate::SessionBuilder::max_redirects), as
    /// Chrome does.
    #[default]
    Follow,
    /// Follow a redirect only to the origin it came from. A redirect to another origin is the
    /// response, not an error, so the caller can check its `location` before following it. A
    /// `location` that is not a URL fails with [`Error::InvalidUrl`](crate::Error::InvalidUrl),
    /// as under [`Follow`](Self::Follow).
    SameOrigin,
    /// Follow no redirect. Its `location` is never read, so one that is not a URL is no error.
    Manual,
}

/// The redirects one request follows, and the headers besides the credentials a redirect to
/// another origin drops.
#[derive(Clone, Copy)]
pub(crate) struct Redirects<'a> {
    pub(crate) policy: RedirectPolicy,
    pub(crate) sensitive: &'a [String],
}

/// The headers a caller set that a redirect to another origin never carries: the Fetch
/// standard's `authorization`, and `cookie` and `proxy-authorization`, which a session sets itself.
const CREDENTIALS: [&str; 3] = ["authorization", "cookie", "proxy-authorization"];

/// Whether `field` stays off a hop to another origin: a credential, or a name the session marked
/// sensitive with [`SessionBuilder::sensitive_header`](crate::SessionBuilder::sensitive_header).
pub(crate) fn is_sensitive(field: &Field, marked: &[String]) -> bool {
    let named = |name: &str| field.name == name.as_bytes();
    CREDENTIALS.iter().any(|name| named(name)) || marked.iter().any(|name| named(name))
}

#[cfg(test)]
mod tests;
