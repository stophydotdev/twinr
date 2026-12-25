use url::Url;

use super::super::Framed;
use super::super::page::third_party;
use super::Navigation;
use crate::session::Inner;
use crate::site::Relation;

impl Navigation<'_> {
    /// What sets the navigation of a frame to `url` apart once its headers are in order.
    pub(in crate::navigation) fn framed(&self, inner: &Inner, url: &Url) -> Option<Framed> {
        let frame = self.frame?;
        let third = frame.within.relation(url) == Relation::CrossSite && !self.detoured;
        Some(Framed {
            loaded: frame.loaded,
            added: third_party(inner).filter(|_| third).collect(),
        })
    }

    /// Whether `url` gets a third party's cookies: it is another site than the page that sends the
    /// navigation there, or than one the frame is in.
    pub(super) fn is_cross_site(&self, url: &Url) -> bool {
        let from = self.initiator.iter();
        let from = from.map(|page| Relation::between(page, url));
        let above = self.frame.iter().map(|frame| frame.within.relation(url));
        from.chain(above)
            .any(|relation| relation == Relation::CrossSite)
    }

    /// Whether `url` is a third party's to the page that a navigation was to open, which a caller
    /// sent to another site: Chrome holds the cookies there and after to that page's site.
    pub(super) fn is_astray(&self, url: &Url) -> bool {
        let pages = self.strayed.as_ref();
        pages.is_some_and(|pages| pages.relation(url) == Relation::CrossSite)
            && (self.initiator.is_none() || self.is_cross_site(url))
    }
}
