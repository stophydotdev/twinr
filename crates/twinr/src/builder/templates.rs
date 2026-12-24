use std::sync::{Arc, Mutex, PoisonError, Weak};

use twinr_h2::FieldName;

use crate::http1;
use crate::persona::Persona;
use crate::session::Template;

/// A persona and its header templates, each with the session's `accept-language` in its slot.
pub(crate) struct Templates {
    pub(super) persona: Arc<Persona>,
    accept_language: Option<String>,
    pub(crate) navigation: Template,
    /// The persona's `navigation_post` template, empty when `POST` follows `navigation`.
    pub(crate) navigation_post: Template,
    pub(crate) http1: Template,
    pub(crate) http1_insecure: Template,
    /// The persona's `POST` templates over HTTP/1.1, each empty when `POST` follows the other.
    pub(crate) http1_post: Template,
    pub(crate) http1_insecure_post: Template,
}

static SHARED: Mutex<Vec<Weak<Templates>>> = Mutex::new(Vec::new());

/// The templates every live session with an equal persona and `accept_language` shares, and the
/// persona every live session with an equal one shares: about 18 KiB that nothing changes.
pub(super) fn shared(persona: Persona, accept_language: Option<String>) -> Arc<Templates> {
    let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
    shared.retain(|templates| templates.strong_count() > 0);
    let live = shared.iter().filter_map(Weak::upgrade);
    let same: Vec<_> = live.filter(|kept| *kept.persona == persona).collect();
    let spoken = same
        .iter()
        .find(|kept| kept.accept_language == accept_language);
    if let Some(templates) = spoken {
        return Arc::clone(templates);
    }
    let known = same.first().map(|kept| Arc::clone(&kept.persona));
    let persona = known.unwrap_or_else(|| Arc::new(persona));
    let templates = Arc::new(templates(persona, accept_language));
    shared.push(Arc::downgrade(&templates));
    templates
}

fn templates(persona: Arc<Persona>, accept_language: Option<String>) -> Templates {
    let headers = &persona.headers;
    let localize =
        |slots: &[(String, Option<String>)]| localized(slots, accept_language.as_deref());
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
        accept_language,
        persona,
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
