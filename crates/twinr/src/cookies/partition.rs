use serde::{Deserialize, Serialize};
use url::Url;

use super::{Cookie, Priority, SameSite, root_path, session_end};
use crate::site::{Ancestors, Relation, schemeful_site};

/// What a `Partitioned` cookie is kept for, as the `DevTools` protocol's `CookiePartitionKey`: only
/// requests with the same key get the cookie, so a site framed in two others has a jar in each.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CookiePartitionKey {
    /// The site of the page in the address bar, such as `https://example.com`.
    pub top_level_site: String,
    /// Whether the request went to another site than that one, or came from a frame of one.
    pub has_cross_site_ancestor: bool,
}

impl CookiePartitionKey {
    /// The key of a request to `url` made `within` some pages, or of a whole page's navigation
    /// there, as Chromium's `CookiePartitionKey::FromNetworkIsolationKey` makes it. `None` under a
    /// page whose origin is opaque.
    pub(super) fn of(url: &Url, within: Option<&Ancestors>) -> Option<Self> {
        let top = within.map_or_else(|| url.origin(), |pages| pages.top.clone());
        let crosses = |pages: &Ancestors| pages.relation(url) == Relation::CrossSite;
        Some(Self {
            top_level_site: schemeful_site(&top)?,
            has_cross_site_ancestor: within.is_some_and(crosses),
        })
    }

    /// The key with its site in the form [`of`](Self::of) gives; `None` when it names no site.
    pub(super) fn normal(self) -> Option<Self> {
        let top = Url::parse(&self.top_level_site).ok()?;
        Some(Self {
            top_level_site: schemeful_site(&top.origin())?,
            ..self
        })
    }
}

/// How an opaque origin is written, which names no site, so an import refuses it.
const OPAQUE: &str = "null";

/// A [`Cookie`] as `DevTools` and Playwright write one.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Exported {
    name: String,
    value: String,
    domain: String,
    #[serde(default = "root_path")]
    path: String,
    #[serde(default = "session_end")]
    expires: f64,
    #[serde(default)]
    http_only: bool,
    #[serde(default)]
    secure: bool,
    same_site: Option<SameSite>,
    #[serde(default)]
    priority: Priority,
    partition_key: Option<Partition>,
    /// In place of a key `DevTools` cannot write: an opaque page's, or an anonymous frame's.
    partition_key_opaque: Option<bool>,
    #[serde(rename = "_crHasCrossSiteAncestor")]
    crosses: Option<bool>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Partition {
    Key(CookiePartitionKey),
    /// Playwright's, which says beside it whether another site is involved, and older `DevTools`
    /// versions', which do not; it is then taken for its own site's when the cookie's domain is in
    /// that site.
    Site(String),
}

impl From<Exported> for Cookie {
    fn from(exported: Exported) -> Self {
        let (domain, crosses) = (exported.domain, exported.crosses);
        let lost = exported.partition_key_opaque;
        let lost = lost.map(|_| Partition::Site(OPAQUE.to_owned()));
        let partition_key = exported
            .partition_key
            .or(lost)
            .map(|partition| match partition {
                Partition::Key(key) => key,
                Partition::Site(site) => CookiePartitionKey {
                    has_cross_site_ancestor: crosses.unwrap_or_else(|| is_foreign(&domain, &site)),
                    top_level_site: site,
                },
            });
        Self {
            name: exported.name,
            value: exported.value,
            domain,
            path: exported.path,
            expires: exported.expires,
            http_only: exported.http_only,
            secure: exported.secure,
            same_site: exported.same_site,
            priority: exported.priority,
            partition_key,
        }
    }
}

/// Whether a cookie for `domain` is a third party's under the top page's `site`.
fn is_foreign(domain: &str, site: &str) -> bool {
    let own = format!("https://{}", domain.trim_start_matches('.'));
    let (Ok(top), Ok(own)) = (Url::parse(site), Url::parse(&own)) else {
        return true;
    };
    Relation::between(&top.origin(), &own) == Relation::CrossSite
}

#[cfg(test)]
mod tests;
