use bytes::Bytes;
use twinr_h2::Field;
use url::Url;

use super::Template;
use crate::hints::is_client_hint;
use crate::site::is_trustworthy;

/// Where a header no template has a place for goes: before the first of these, which Chrome's
/// network service adds to those a request comes with.
const ADDED_LATER: [&str; 6] = [
    "sec-fetch-site",
    "referer",
    "accept-encoding",
    "accept-language",
    "cookie",
    "priority",
];

/// Headers that go out whatever a caller leaves out: Chrome's network service or the connection
/// adds them.
const ALWAYS: [&str; 9] = [
    "accept-encoding",
    "accept-language",
    "connection",
    "content-length",
    "cookie",
    "host",
    "priority",
    "referer",
    "user-agent",
];

/// How a changed request keeps the form of the one the page asked for: its method and URL, which
/// choose the header order, and the headers named for it and left out of it.
#[derive(Debug)]
pub(crate) struct Reshaped {
    pub(crate) method: String,
    pub(crate) url: Url,
    /// The names as given, in any case.
    pub(crate) named: Vec<Bytes>,
    pub(crate) without: Vec<String>,
}

/// A changed request's fields, kept to finish its headers once they are in order, and whether an
/// open page makes it.
pub(super) struct Unfinished<'a> {
    of: &'a Reshaped,
    given: Vec<Field>,
    paged: bool,
}

/// Finishes the `headers` of a request to `url` that the template `slots` ordered, when it was
/// changed. `insecure` is the template over plain `http`, when it goes over HTTP/1.1.
pub(super) fn finish(
    unfinished: Option<Unfinished<'_>>,
    headers: &mut Vec<Field>,
    (url, slots, insecure): (&Url, &Template, Option<&Template>),
) {
    if let Some(unfinished) = unfinished {
        unfinished.finish(headers, url, (slots, insecure));
    }
}

impl Reshaped {
    pub(super) fn unfinished(&self, fields: &[Field], paged: bool) -> Unfinished<'_> {
        Unfinished {
            of: self,
            given: fields.to_vec(),
            paged,
        }
    }

    /// The method and URL that choose the header template for a request to `url`. One a page on a
    /// trustworthy origin asked for keeps its headers wherever it goes.
    pub(super) fn form<'a>(&'a self, url: &'a Url) -> (&'a str, &'a Url) {
        let asked = Some(&self.url).filter(|asked| is_trustworthy(asked));
        (&self.method, asked.unwrap_or(url))
    }

    fn names(&self, field: &Field) -> bool {
        let mut named = self.named.iter();
        named.any(|name| name.eq_ignore_ascii_case(&field.name))
    }

    fn leaves_out(&self, field: &Field) -> bool {
        let named = |name: &str| is(name, field);
        let mut without = self.without.iter();
        without.any(|name| named(name))
            && !ALWAYS.into_iter().any(named)
            && !is_fetch_metadata(field)
    }
}

impl Unfinished<'_> {
    fn finish(
        &self,
        headers: &mut Vec<Field>,
        url: &Url,
        (slots, insecure): (&Template, Option<&Template>),
    ) {
        let of = self.of;
        let (was, is_now) = (is_trustworthy(&of.url), is_trustworthy(url));
        headers.retain(|field| {
            let foreign = was && !is_now && is_fetch_metadata(field);
            let foreign = foreign || !was && is_now && is_client_hint(field);
            of.names(field) || !(foreign || of.leaves_out(field))
        });
        if let Some(coding) = self.coding(insecure.filter(|_| was && !is_now)) {
            let sent = headers.iter_mut();
            sent.filter(|field| is("accept-encoding", field))
                .for_each(|field| field.value = coding.clone());
        }
        let mut extra = Vec::new();
        for name in &of.named {
            let mut own = slots.iter();
            let slotted = self.paged || own.any(|(slot, _)| slot.eq_ignore_ascii_case(name));
            extra.extend(self.place(headers, name, (slotted, insecure.is_some())));
        }
        let later = |field: &Field| ADDED_LATER.iter().any(|name| is(name, field));
        let at = headers.iter().position(later).unwrap_or(headers.len());
        headers.splice(at..at, extra);
    }

    /// The `accept-encoding` to send in place of the template's: none is asked for with a `range`,
    /// and what `insecure`, the template over plain `http`, asks for once the request goes there.
    fn coding(&self, insecure: Option<&Template>) -> Option<Bytes> {
        let named = |name: &str| {
            let mut named = self.of.named.iter();
            named.any(|named| named.eq_ignore_ascii_case(name.as_bytes()))
        };
        if named("accept-encoding") {
            return None;
        }
        if named("range") {
            return Some(Bytes::from_static(b"identity"));
        }
        let mut slots = insecure?.iter();
        let coding = slots.find(|(name, _)| name.eq_ignore_ascii_case(b"accept-encoding"))?;
        coding.1.clone()
    }

    /// Takes the header called `name` out of `headers` unless it is `slotted`, put in its place by
    /// a template. Over HTTP/1.1 one that Chrome writes in lowercase is `cased` as it was named.
    fn place(
        &self,
        headers: &mut Vec<Field>,
        name: &Bytes,
        (slotted, cased): (bool, bool),
    ) -> Option<Field> {
        let same = |field: &Field| field.name.eq_ignore_ascii_case(name);
        let sent = self.given.iter().find(|field| same(field))?;
        let written = if cased {
            name.clone()
        } else {
            name.to_ascii_lowercase().into()
        };
        let mut found = headers.iter_mut().filter(|field| same(field));
        let Some(field) = found.next().filter(|_| slotted) else {
            headers.retain(|field| !same(field));
            return Some(Field::new(written, sent.value.clone()));
        };
        let lower = !field.name.iter().any(u8::is_ascii_uppercase);
        field.name = if lower { written } else { field.name.clone() };
        None
    }
}

fn is_fetch_metadata(field: &Field) -> bool {
    field.name.to_ascii_lowercase().starts_with(b"sec-fetch-")
}

fn is(name: &str, field: &Field) -> bool {
    field.name.eq_ignore_ascii_case(name.as_bytes())
}
