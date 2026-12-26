use bytes::Bytes;
use twinr_h2::Field;

use super::{Kind, Load};
use crate::hints::is_client_hint;
use crate::navigation::Framed;
use crate::persona::{HeaderOrders, Persona, SubresourceKind, Subresources, names};
use crate::session::Template;

/// How a persona's browser sends one kind of page request.
#[derive(Clone, Copy)]
pub(crate) struct Sent<'a> {
    captured: &'a Subresources,
    sends: Kind,
    pub(crate) kind: &'a SubresourceKind,
}

impl<'a> Sent<'a> {
    pub(crate) const fn new(captured: &'a Subresources, sends: Kind) -> Self {
        let kind = match sends {
            Kind::Fetch(_) | Kind::Preflight => &captured.fetch,
            Kind::Load(Load::Script) => &captured.script,
            Kind::Load(Load::AsyncScript) => &captured.async_script,
            Kind::Load(Load::Module) => &captured.module,
            Kind::Load(Load::Style) => &captured.style,
            Kind::Load(Load::Image) => &captured.image,
            Kind::Load(Load::Font) => &captured.font,
            Kind::Load(Load::Worker) => &captured.worker,
            Kind::Load(Load::Events) => &captured.events,
            Kind::Load(Load::Beacon) => &captured.beacon,
            Kind::Load(Load::Audio) => &captured.audio,
            Kind::Load(Load::Video) => &captured.video,
            Kind::Load(Load::Track) => &captured.track,
            Kind::Load(Load::Manifest) => &captured.manifest,
            Kind::Load(Load::Prefetch) => &captured.prefetch,
            Kind::Load(Load::SharedWorker) => &captured.shared_worker,
        };
        Self {
            captured,
            sends,
            kind,
        }
    }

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
        let orders = http1_orders(self.captured, trustworthy);
        let mut fields = self.ordered(orders, navigation, given);
        for field in &mut fields {
            let mut recased = self.kind.http1_names.iter();
            let recased = recased.find(|name| name.as_bytes().eq_ignore_ascii_case(&field.name));
            let name = recased.map(|name| Bytes::from(name.clone()));
            field.name = name.unwrap_or_else(|| field.name.clone());
        }
        fields
    }

    /// The order the request follows, and the one it follows when it carries the hints its origin
    /// asked for. It `accepts` when the page set its `accept`.
    fn order(self, orders: &HeaderOrders, accepts: bool) -> (&String, Option<&String>) {
        match self.sends {
            Kind::Preflight => (&orders.preflight, None),
            Kind::Load(Load::Worker | Load::SharedWorker) => (&orders.worker, None),
            Kind::Load(Load::Module | Load::Font) => {
                (&orders.origin, orders.hinted_origin.as_ref())
            }
            Kind::Load(Load::Events) => (&orders.events, orders.hinted_events.as_ref()),
            Kind::Fetch(_) | Kind::Load(_) if accepts => {
                (&orders.accept, orders.hinted_accept.as_ref())
            }
            Kind::Fetch(_) | Kind::Load(_) => (&orders.order, orders.hinted.as_ref()),
        }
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
        let listed = |order: &str, field: &Field| names(order).any(|name| is(name, field));
        let asked = |field: &Field| is_client_hint(field) && !listed(&orders.order, field);
        let hinted = given.iter().any(asked);
        let accepts = given.iter().any(|field| field.name == "accept");
        let (plain, with_hints) = self.order(orders, accepts);
        let order = with_hints.filter(|_| hinted).unwrap_or(plain);
        let length = given.iter().find(|field| field.name == "content-length");
        let length = length.map(|field| field.value.clone());
        let bodiless = length.as_ref().is_some_and(|length| length == "0");
        let default = |name: &str| {
            let mut own = self.kind.defaults.iter();
            let own = own.find(|(own, _)| own.as_str().eq_ignore_ascii_case(name));
            let own = own.filter(|(own, _)| !(bodiless && own.as_str() == "content-type"));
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
        let unlisted = given.into_iter().filter(|field| {
            !(listed(order, field) || listed(&self.captured.h2.order, field) || asked(field))
        });
        let unlisted: Vec<Field> = unlisted.collect();
        fields.splice(page_set..page_set, unlisted);
        if let Some(length) = length {
            measure(&mut fields, length);
        }
        fields
    }
}

/// Gives a body its `length` where the order has no place for it, as that of a font, which only a
/// caller sends one with.
fn measure(fields: &mut Vec<Field>, length: Bytes) {
    if fields.iter().any(|field| is("content-length", field)) {
        return;
    }
    let connection = fields.iter().position(|field| is("connection", field));
    let (at, name) = connection.map_or((0, "content-length"), |at| (at + 1, "Content-Length"));
    fields.insert(at, Field::new(name, length));
}

/// Finishes the `headers` of a `frame`'s navigation: one the page above loads names no user, and
/// a form's `content-type` and `origin` and what a third party's adds go where the frame's browser
/// has them. `http1` is whether its origin is trustworthy, when it goes over HTTP/1.1.
pub(crate) fn framed(
    persona: &Persona,
    http1: Option<bool>,
    (headers, frame): (&mut Vec<Field>, Option<Framed>),
) {
    let (Some(frame), Some(captured)) = (frame, &persona.subresources) else {
        return;
    };
    if frame.loaded {
        headers.retain(|field| !is("sec-fetch-user", field));
    }
    let orders = http1.map_or(&captured.h2, |trustworthy| {
        http1_orders(captured, trustworthy)
    });
    let form = |field: &Field| is("content-type", field) || is("origin", field);
    let moved: Vec<Field> = headers.extract_if(.., |field| form(field)).collect();
    let order: Vec<&str> = names(&orders.frame_post).collect();
    for name in &order {
        let mut fields = moved.iter().chain(&frame.added);
        if let Some(field) = fields.find(|field| is(name, field)) {
            let before = order.iter().take_while(|before| *before != name);
            let after = headers
                .iter()
                .rposition(|sent| before.clone().any(|before| is(before, sent)));
            let name = Bytes::copy_from_slice(name.as_bytes());
            let field = Field::new(name, field.value.clone());
            headers.insert(after.map_or(0, |after| after + 1), field);
        }
    }
}

const fn http1_orders(captured: &Subresources, trustworthy: bool) -> &HeaderOrders {
    if trustworthy {
        &captured.http1
    } else {
        &captured.http1_insecure
    }
}

fn is(name: &str, field: &Field) -> bool {
    name.as_bytes().eq_ignore_ascii_case(&field.name)
}
