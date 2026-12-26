use twinr_h2::Field;

use super::Inner;
use super::reshaped::{Reshaped, finish};
use crate::error::Error;
use crate::hints::{is_client_hint, send_late};
use crate::http1;
use crate::navigation::{Framed, Hop};
use crate::pool::Origin;
use crate::site::is_trustworthy;
use crate::subresource::{Sent, framed};

/// What gives a request's headers their order: how a page sends it when one does or its frame when
/// that navigates, the client hints that go out `late`, all of them when `hints_late`, and what a
/// caller changed.
pub(super) struct Form<'a> {
    pub(super) page: Option<Sent<'a>>,
    pub(super) frame: Option<Framed>,
    pub(super) hints_late: bool,
    pub(super) late: Vec<Field>,
    pub(super) reshaped: Option<&'a Reshaped>,
}

impl Form<'_> {
    fn is_late(&self, field: &Field) -> bool {
        let mut late = self.late.iter();
        is_client_hint(field) && (self.hints_late || late.any(|late| late.name == field.name))
    }
}

impl Inner {
    /// The headers of `hop` over HTTP/2, from the `fields` it sends beside its template's.
    pub(super) fn h2_headers(&self, hop: &Hop, fields: Vec<Field>, form: Form<'_>) -> Vec<Field> {
        let asked = form.reshaped.map(|reshaped| &reshaped.method);
        let navigation = self.navigation_template(asked.unwrap_or(&hop.method));
        let page = form.page;
        let changed = form.reshaped;
        let unfinished = changed.map(|reshaped| reshaped.unfinished(&fields, page.is_some()));
        let mut headers = match page {
            Some(page) => page.h2(navigation, fields),
            None => send_late(http1::ordered(navigation, &[], fields), |field| {
                form.is_late(field)
            }),
        };
        framed(&self.persona, None, (&mut headers, form.frame));
        finish(unfinished, &mut headers, (&hop.url, navigation, None));
        headers
    }

    /// As [`h2_headers`](Self::h2_headers), over HTTP/1.1 to `origin`.
    pub(super) fn http1_headers(
        &self,
        hop: &Hop,
        fields: Vec<Field>,
        (form, origin): (Form<'_>, &Origin),
    ) -> Result<Vec<Field>, Error> {
        let asked = form.reshaped.map(|reshaped| reshaped.form(&hop.url));
        let (method, url) = asked.unwrap_or((&hop.method, &hop.url));
        let navigation = self.navigation_template(method);
        let template = self.http1_template(method, url, origin)?;
        let trustworthy = is_trustworthy(url);
        let page = form.page;
        let changed = form.reshaped;
        let unfinished = changed.map(|reshaped| reshaped.unfinished(&fields, page.is_some()));
        let mut headers = match page {
            Some(page) => page.http1(trustworthy, template, fields),
            None => send_late(http1::ordered(template, navigation, fields), |field| {
                form.is_late(field)
            }),
        };
        framed(&self.persona, Some(trustworthy), (&mut headers, form.frame));
        let insecure = Some(&self.templates.http1_insecure);
        finish(unfinished, &mut headers, (&hop.url, template, insecure));
        Ok(headers)
    }
}
