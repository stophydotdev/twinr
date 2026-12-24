use std::time::SystemTime;

use super::{Context, Jar, SameSite, alive, is_namesake, rules, set};
use crate::site::{Document, Relation, is_trustworthy};

impl Jar {
    pub(crate) fn shown_to(&self, page: &Document, now: SystemTime) -> String {
        let context = if is_third_party(page) {
            Context::CrossSitePage
        } else {
            Context::SameSite
        };
        let within = (context, Some(&page.within), now);
        let shown = self.pairs(&page.url, within, |cookie| !cookie.http_only);
        shown.unwrap_or_default()
    }

    pub(crate) fn write_from(&self, page: &Document, line: &str, now: SystemTime) {
        if line.contains(|letter: char| letter.is_ascii_control() && letter != '\t') {
            return;
        }
        let Some(cookie) = rules::parse(line, (&page.url, Some(&page.within)), now) else {
            return;
        };
        let mut cookies = self.lock();
        let hidden = cookies.iter().any(|stored| {
            let kept = &stored.cookie;
            kept.http_only && alive(kept, now) && is_namesake(kept, &cookie)
        });
        let insecure = !is_trustworthy(&page.url) && rules::overlays_secure(&cookies, &cookie);
        let foreign = is_third_party(page) && cookie.same_site != Some(SameSite::None);
        if !(cookie.http_only || hidden || insecure || foreign) {
            set(&mut cookies, cookie, now);
        }
    }
}

fn is_third_party(page: &Document) -> bool {
    page.within.relation(&page.url) == Relation::CrossSite
}

#[cfg(test)]
mod tests;
