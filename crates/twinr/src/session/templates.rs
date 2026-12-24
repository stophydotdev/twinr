use url::Url;

use super::{Inner, Template};
use crate::error::Error;
use crate::pool::Origin;
use crate::site::is_trustworthy;

impl Inner {
    /// Whether the persona's browser writes a reload's `cache-control` ahead of its other headers:
    /// its navigations then have a slot for it.
    pub(super) fn reloads_first(&self) -> bool {
        let mut slots = self.templates.navigation.iter();
        slots.any(|(name, _)| name == "cache-control")
    }

    /// The HTTP/2 template a navigation by `method` follows: the persona's `POST` one when it has
    /// one, else its navigation template.
    pub(super) fn navigation_template(&self, method: &str) -> &Template {
        let templates = &self.templates;
        if method == "POST" && !templates.navigation_post.is_empty() {
            &templates.navigation_post
        } else {
            &templates.navigation
        }
    }

    /// The HTTP/1.1 template for a navigation by `method` to `url`: the plain `http` one unless
    /// the origin is potentially trustworthy, and its `POST` one when the persona has one.
    pub(super) fn http1_template(
        &self,
        method: &str,
        url: &Url,
        origin: &Origin,
    ) -> Result<&Template, Error> {
        let templates = &self.templates;
        let (get, post) = if is_trustworthy(url) {
            (&templates.http1, &templates.http1_post)
        } else {
            (&templates.http1_insecure, &templates.http1_insecure_post)
        };
        let template = if method == "POST" && !post.is_empty() {
            post
        } else {
            get
        };
        if template.is_empty() {
            let (origin, persona) = (origin.authority(), self.persona.name.clone());
            return Err(Error::Http1 { origin, persona });
        }
        Ok(template)
    }
}
