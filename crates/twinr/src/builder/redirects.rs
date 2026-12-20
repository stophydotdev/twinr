use super::SessionBuilder;
use crate::redirect::RedirectPolicy;

impl SessionBuilder {
    /// Which redirects the session's requests follow; [`RedirectPolicy::Follow`] by default, as
    /// Chrome does. [`RequestBuilder::redirect_policy`](crate::RequestBuilder::redirect_policy)
    /// sets it for one request.
    #[must_use]
    pub const fn redirect_policy(mut self, policy: RedirectPolicy) -> Self {
        self.redirects = policy;
        self
    }

    /// Marks a header the caller sets, such as `x-api-key`, as a credential: a redirect to
    /// another origin drops it, as it always drops `authorization`, `cookie` and
    /// `proxy-authorization`. The name is matched without regard to case. Cookies from the
    /// session's jar still go to the new origin by its own rules.
    #[must_use]
    pub fn sensitive_header(mut self, name: impl AsRef<str>) -> Self {
        self.sensitive_headers
            .push(name.as_ref().to_ascii_lowercase());
        self
    }
}
