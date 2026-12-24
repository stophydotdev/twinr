use url::{Position, Url};

use super::lookup::Asked;
use crate::site::schemeful_site;
use crate::subresource::Credentials;

/// The sites of the page the user sees and of the frame that asks, Chromium's
/// `NetworkIsolationKey`.
pub(crate) type Partition = (Url, Url);

/// What one entry is kept under, as Chromium's `HttpCache::GenerateCacheKey` has it: the URL
/// without its fragment and credentials, the sites it was asked from, and apart from the others a
/// frame's page, a navigation another site started and a request without credentials.
#[derive(PartialEq, Eq, Hash)]
pub(super) struct Key {
    pub(super) url: String,
    pub(super) sites: (String, String),
    pub(super) apart: Option<Apart>,
    pub(super) anonymous: bool,
}

/// The navigations kept apart from every other request for the same URL.
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Apart {
    Frame,
    CrossSite,
}

impl Key {
    /// The key for `url` as it is `asked` for. `None` when a site is opaque, which Chromium never
    /// caches for.
    pub(super) fn of(url: &Url, asked: &Asked<'_>, partition: Option<&Partition>) -> Option<Self> {
        let page = asked.subresource.map(|sent| sent.page.as_ref());
        let sites = match (partition, page, asked.frame) {
            (Some((top, frame)), ..) => (top.origin(), frame.origin()),
            (None, Some(page), _) => (page?.within.top.clone(), page?.url.origin()),
            (None, None, Some(frame)) => (frame.within.top.clone(), url.origin()),
            (None, None, None) => (url.origin(), url.origin()),
        };
        let from = |site: &str| {
            let named = asked.fields.iter();
            let mut named = named.filter(|field| field.name == "sec-fetch-site");
            named.any(|field| field.value == site)
        };
        let anonymous = asked
            .subresource
            .is_some_and(|sent| match sent.credentials() {
                Credentials::Omit => true,
                Credentials::SameOrigin => !from("same-origin"),
                Credentials::Include => false,
            });
        let crossed = asked.subresource.is_none() && from("cross-site");
        let crossed = crossed.then_some(Apart::CrossSite);
        Some(Self {
            url: address(url),
            sites: (schemeful_site(&sites.0)?, schemeful_site(&sites.1)?),
            apart: asked.frame.map(|_| Apart::Frame).or(crossed),
            anonymous,
        })
    }

    pub(super) const fn bytes(&self) -> usize {
        size_of::<Self>() + self.url.len() + self.sites.0.len() + self.sites.1.len()
    }
}

/// `url` without its fragment, user and password.
pub(super) fn address(url: &Url) -> String {
    let rest = &url[Position::BeforeHost..Position::AfterQuery];
    format!("{}://{rest}", url.scheme())
}
