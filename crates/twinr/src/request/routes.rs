use std::sync::Arc;

use super::RequestBuilder;
use crate::proxy::Proxy;
use crate::redirect::{RedirectPolicy, ReferrerPolicy};

impl RequestBuilder {
    /// Trims this request's `referer` by `policy`, the `referrer-policy` of the page it leaves,
    /// in place of Chrome's default, `strict-origin-when-cross-origin`.
    pub(crate) const fn referrer_policy(mut self, policy: Option<ReferrerPolicy>) -> Self {
        self.referrer_policy = policy;
        self
    }

    /// Whether a redirect is followed: [`RedirectPolicy::Follow`] with `true` and
    /// [`RedirectPolicy::Manual`] with `false`, in place of the session's
    /// [`redirect_policy`](crate::SessionBuilder::redirect_policy).
    pub const fn follow_redirects(self, follow: bool) -> Self {
        let policy = if follow {
            RedirectPolicy::Follow
        } else {
            RedirectPolicy::Manual
        };
        self.redirect_policy(policy)
    }

    /// Which redirects this request follows, in place of the session's
    /// [`redirect_policy`](crate::SessionBuilder::redirect_policy). A redirect not followed is the
    /// response, so the caller can check the target before following it.
    pub const fn redirect_policy(mut self, policy: RedirectPolicy) -> Self {
        self.redirects = Some(policy);
        self
    }

    /// Sends this request through `url` in place of the session's proxy, in any form
    /// [`SessionBuilder::proxy`](crate::SessionBuilder::proxy) takes and with the same
    /// [`PrivateAddresses`](crate::PrivateAddresses) checks. Its connections are reused only by
    /// requests to the same origin through the same proxy with the same credentials, never by
    /// direct ones or another proxy's. A URL twinr cannot use fails [`send`](Self::send) with
    /// [`Error::InvalidProxy`](crate::Error::InvalidProxy).
    pub fn proxy(mut self, url: impl AsRef<str>) -> Self {
        self.proxy = Some(Proxy::parse(url.as_ref()).map(|proxy| Some(Arc::new(proxy))));
        self
    }

    /// Sends this request straight to the origin, not through the session's proxy.
    pub fn no_proxy(mut self) -> Self {
        self.proxy = Some(Ok(None));
        self
    }
}
