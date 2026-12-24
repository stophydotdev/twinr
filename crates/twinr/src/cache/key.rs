use twinr_h2::Field;
use url::{Position, Url};

use crate::site::schemeful_site;
use crate::subresource::{Credentials, Kind, Subresource};

/// The sites of the page the user sees and of the frame that asks, Chromium's
/// `NetworkIsolationKey`.
pub(crate) type Partition = (Url, Url);

/// What one entry is kept under, as Chromium's `HttpCache::GenerateCacheKey` has it: the URL
/// without its fragment and credentials, the sites it was asked from, and apart from the others a
/// navigation another site started and a request without credentials.
#[derive(PartialEq, Eq, Hash)]
pub(super) struct Key {
    pub(super) url: String,
    sites: (String, String),
    crossed: bool,
    anonymous: bool,
}

impl Key {
    /// The key for `url` asked for with `fields`, a navigation unless it is a `subresource`.
    /// `None` when a site is opaque, which Chromium never caches for.
    pub(super) fn of(
        url: &Url,
        fields: &[Field],
        subresource: Option<&Subresource>,
        partition: Option<&Partition>,
    ) -> Option<Self> {
        let page = subresource.map_or(Some(url), |sent| sent.page.as_ref())?;
        let (top, frame) = partition.map_or((page, page), |(top, frame)| (top, frame));
        let from = |site: &str| {
            let named = fields.iter().find(|field| field.name == "sec-fetch-site");
            named.is_some_and(|field| field.value == site)
        };
        let anonymous = subresource.is_some_and(|sent| match sent.kind {
            Kind::Fetch(Credentials::Omit) => true,
            Kind::Fetch(Credentials::SameOrigin) => !from("same-origin"),
            Kind::Fetch(Credentials::Include) | Kind::Script | Kind::AsyncScript => false,
        });
        Some(Self {
            url: address(url),
            sites: (schemeful_site(top)?, schemeful_site(frame)?),
            crossed: subresource.is_none() && from("cross-site"),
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
