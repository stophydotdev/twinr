use bytes::Bytes;
use twinr_h2::Field;
use url::{Origin, Url};

use crate::error::Error;
use crate::hints::is_client_hint;
use crate::persona::{HeaderOrders, Persona, SubresourceKind, Subresources, names};
use crate::session::Template;
use crate::site::{Relation, is_trustworthy};

/// Which cookies a page's [`fetch`](crate::Tab::fetch) sends and keeps, as the `credentials`
/// option of JavaScript's `fetch()` says.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Credentials {
    /// None, to any origin.
    Omit,
    /// Only to and from the page's own origin, as `fetch()` does unless told otherwise.
    #[default]
    SameOrigin,
    /// To and from every origin, within what each cookie's `SameSite` allows.
    Include,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Fetch(Credentials),
    Script,
    AsyncScript,
}

/// A request an open page makes, rather than a navigation.
#[derive(Clone, Debug)]
pub(crate) struct Subresource {
    pub(crate) kind: Kind,
    pub(crate) page: Option<Url>,
}

/// Headers the browser sets on a page's request and refuses from the page's JavaScript.
const SET_BY_BROWSER: [&str; 3] = ["accept-encoding", "origin", "referer"];

impl Subresource {
    /// Refuses a request no page can send, or whose persona was captured without a page's.
    pub(crate) fn check(
        &self,
        persona: &Persona,
        (method, headers, body): (&str, &[Field], &Bytes),
    ) -> Result<(), Error> {
        if self.page.is_none() {
            return Err(Error::NoPage);
        }
        let named = |field: &&Field| {
            let name = String::from_utf8_lossy(&field.name);
            SET_BY_BROWSER.contains(&name.as_ref()) || name.starts_with("sec-fetch-")
        };
        let refused = headers.iter().find(|field| match self.kind {
            Kind::Fetch(_) => named(field),
            Kind::Script | Kind::AsyncScript => true,
        });
        if let Some(field) = refused {
            let name = String::from_utf8_lossy(&field.name);
            let reason = format!("the browser sets a page request's {name:?} itself");
            return Err(Error::InvalidHeader(reason));
        }
        if !body.is_empty() && matches!(method, "GET" | "HEAD") {
            let reason = format!("a page cannot send a body with {method}");
            return Err(Error::Conflict(reason));
        }
        if persona.subresources.is_none() {
            let persona = persona.name.clone();
            return Err(Error::NoSubresources { persona });
        }
        Ok(())
    }

    /// Refuses mixed content, as Chrome does: a page on `https` requests nothing over plain `http`
    /// but from a loopback host.
    pub(crate) fn check_target(&self, url: &Url) -> Result<(), Error> {
        let page = self.page.as_ref();
        if page.is_some_and(|page| page.scheme() == "https") && !is_trustworthy(url) {
            let reason = "a page on https cannot request http://".to_owned();
            return Err(Error::Conflict(reason));
        }
        Ok(())
    }

    /// How `persona`'s browser sends the request; `None` when it was captured without one.
    pub(crate) fn sent_by<'a>(&self, persona: &'a Persona) -> Option<Sent<'a>> {
        let captured = persona.subresources.as_ref()?;
        let kind = match self.kind {
            Kind::Fetch(_) => &captured.fetch,
            Kind::Script => &captured.script,
            Kind::AsyncScript => &captured.async_script,
        };
        Some(Sent { captured, kind })
    }

    /// Whether cookies go with the request, `relation` being its page's to every URL so far.
    pub(crate) fn credentialed(&self, relation: Relation) -> bool {
        match self.kind {
            Kind::Fetch(Credentials::Omit) => false,
            Kind::Fetch(Credentials::SameOrigin) => relation == Relation::SameOrigin,
            Kind::Fetch(Credentials::Include) | Kind::Script | Kind::AsyncScript => true,
        }
    }

    /// The `origin` the request names, as the Fetch standard appends one: to a `fetch()` that has
    /// left the page's origin or whose `method` may change something; `null` once `tainted`.
    pub(crate) fn origin(
        &self,
        page: &Origin,
        relation: Relation,
        (method, tainted): (&str, bool),
    ) -> Option<String> {
        let names = relation != Relation::SameOrigin || !matches!(method, "GET" | "HEAD");
        let whole = (!tainted).then(|| page.ascii_serialization());
        let origin = whole.unwrap_or_else(|| "null".to_owned());
        (matches!(self.kind, Kind::Fetch(_)) && names).then_some(origin)
    }
}

/// How a persona's browser sends one kind of page request.
#[derive(Clone, Copy)]
pub(crate) struct Sent<'a> {
    captured: &'a Subresources,
    pub(crate) kind: &'a SubresourceKind,
}

impl Sent<'_> {
    pub(crate) fn h2(self, navigation: &Template, given: Vec<Field>) -> Vec<Field> {
        self.ordered(&self.captured.h2, navigation, given)
    }

    /// The fields over HTTP/1.1, to a `trustworthy` origin or over plain `http`.
    pub(crate) fn http1(
        self,
        trustworthy: bool,
        navigation: &Template,
        given: Vec<Field>,
    ) -> Vec<Field> {
        let orders = if trustworthy {
            &self.captured.http1
        } else {
            &self.captured.http1_insecure
        };
        self.ordered(orders, navigation, given)
    }

    /// The fields a page's request sends: every name of the order that `given`, the kind or else
    /// `navigation`, the template of a navigation over the same protocol, has a value for. A header
    /// no order names, which only the page can have set, goes before `origin`, where the headers a
    /// page sets end; one that only HTTP/2 or a secure context sends is left out elsewhere.
    fn ordered(
        self,
        orders: &HeaderOrders,
        navigation: &Template,
        given: Vec<Field>,
    ) -> Vec<Field> {
        let is = |name: &str, field: &Field| name.as_bytes().eq_ignore_ascii_case(&field.name);
        let listed = |order: &str, field: &Field| names(order).any(|name| is(name, field));
        let asked = |field: &Field| is_client_hint(field) && !listed(&orders.order, field);
        let hinted = given.iter().any(asked);
        let accepts = given.iter().any(|field| field.name == "accept");
        let order = match (hinted, accepts) {
            (true, true) => orders.hinted_accept.as_ref().unwrap_or(&orders.accept),
            (true, false) => orders.hinted.as_ref().unwrap_or(&orders.order),
            (false, true) => &orders.accept,
            (false, false) => &orders.order,
        };
        let default = |name: &str| {
            let mut own = self.kind.defaults.iter();
            let own = own.find(|(own, _)| own.as_str().eq_ignore_ascii_case(name));
            let mut slots = navigation.iter();
            let slot = slots.find(|(slot, _)| slot.eq_ignore_ascii_case(name.as_bytes()));
            own.map_or_else(
                || slot.and_then(|(_, value)| value.clone()),
                |(_, value)| value.clone().map(Bytes::from),
            )
        };
        let filled = |name: &str| {
            let set = given.iter().find(|field| is(name, field));
            let value = set.map(|field| field.value.clone());
            let value = value.or_else(|| default(name))?;
            Some(Field::new(Bytes::copy_from_slice(name.as_bytes()), value))
        };
        let before = names(order).take_while(|name| !name.eq_ignore_ascii_case("origin"));
        let page_set = before.filter_map(filled).count();
        let mut fields: Vec<Field> = names(order).filter_map(filled).collect();
        let unlisted = given
            .into_iter()
            .filter(|field| !listed(order, field) && !listed(&self.captured.h2.order, field));
        let unlisted: Vec<Field> = unlisted.collect();
        fields.splice(page_set..page_set, unlisted);
        fields
    }
}
