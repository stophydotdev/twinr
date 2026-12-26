use twinr_h2::Field;
use url::Url;

use super::Navigation;
use crate::error::Error;
use crate::redirect::ReferrerPolicy;
use crate::site::{Ancestors, Document, Relation};

impl Navigation<'_> {
    /// Refuses `url`, which a caller sends the request to, for what the pages around it forbid.
    pub(in crate::navigation) fn check_target(&self, url: &Url) -> Result<(), Error> {
        self.within()
            .map_or(Ok(()), |within| within.check_target(url))
    }

    /// The pages the request is made in, unless it is a whole page's navigation.
    pub(in crate::navigation) fn within(&self) -> Option<&Ancestors> {
        let page = self.page.as_ref().map(|page| &page.document.within);
        page.or_else(|| self.frame.map(|frame| &frame.within))
    }

    /// Takes `url` as where a caller sends the request for `asked`. Returns the `referer` to send
    /// there: the one `named` for it, whole, or else the page's, one of its `headers`, when its
    /// policy trims it alike for both, as Chromium's `URLRequest` drops any other.
    pub(in crate::navigation) fn change(
        &mut self,
        (asked, url): (&Url, &Url),
        named: Option<&Field>,
        headers: &[Field],
    ) -> Option<Field> {
        let opened = Document::top(asked.clone()).within;
        if self.within().is_none() && opened.relation(url) == Relation::CrossSite {
            self.strayed = Some(Box::new(opened));
        }
        self.detoured |= asked.origin() != url.origin();
        if let Some(page) = &mut self.page {
            page.change(url);
        }
        if named.is_some() {
            self.policy = ReferrerPolicy::UnsafeUrl;
        }
        let pages = headers.iter().find(|field| field.name == "referer");
        let sent = named.or(pages)?;
        let from = std::str::from_utf8(&sent.value).ok()?;
        let trimmed = self.policy.referer(&Url::parse(from).ok()?, url)?;
        let kept = named.is_some() || trimmed == from;
        kept.then(|| Field::new("referer", trimmed))
    }
}
