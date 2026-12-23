use crate::h2::FieldName;

use crate::http1;
use crate::persona::Persona;
use crate::session::Template;

/// A persona's header templates, each with the session's `accept-language` in its slot.
pub(super) struct Templates {
    pub(super) navigation: Template,
    pub(super) navigation_post: Template,
    pub(super) http1: Template,
    pub(super) http1_insecure: Template,
    pub(super) http1_post: Template,
    pub(super) http1_insecure_post: Template,
}

pub(super) fn templates(persona: &Persona, accept_language: Option<&str>) -> Templates {
    let headers = &persona.headers;
    let localize = |slots: &[(String, Option<String>)]| localized(slots, accept_language);
    let named = |slots: &[(FieldName, Option<String>)]| {
        let slots = slots.iter();
        let slots = slots.map(|(name, value)| (name.as_str().to_owned(), value.clone()));
        localize(&slots.collect::<Vec<_>>())
    };
    Templates {
        navigation: named(&headers.navigation),
        navigation_post: named(&headers.navigation_post),
        http1: localize(&headers.http1),
        http1_insecure: localize(&headers.http1_insecure),
        http1_post: localize(&headers.http1_post),
        http1_insecure_post: localize(&headers.http1_insecure_post),
    }
}

/// A template with `accept_language` in place of its default.
fn localized(slots: &[(String, Option<String>)], accept_language: Option<&str>) -> Template {
    let slots = slots.iter().map(|(name, value)| {
        let language = name.eq_ignore_ascii_case("accept-language");
        let value = if language {
            accept_language.map(str::to_owned)
        } else {
            value.clone()
        };
        (name.clone(), value)
    });
    http1::template(&slots.collect::<Vec<_>>())
}
