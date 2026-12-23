use crate::h2::Field;
use bytes::Bytes;

use crate::error::Error;
use crate::limiter::Limiter;
use crate::locale::Locale;
use crate::session::Inner;

/// What a session gives each request and a request may set for itself: the locale its
/// `accept-language` asks in and the lane of the session's limiter that holds it.
#[derive(Clone, Debug, Default)]
pub(crate) struct Settings {
    pub(crate) locale: Option<String>,
    pub(crate) lane: Option<String>,
}

impl Settings {
    /// The `accept-language` this locale makes from the persona's, which a persona that sends
    /// none never gets.
    pub(crate) fn accept_language(&self, inner: &Inner) -> Result<Option<Field>, Error> {
        let Some(tag) = &self.locale else {
            return Ok(None);
        };
        let locale = Locale::new(tag.clone())?;
        let persona = &inner.persona;
        let value = persona
            .navigation_header("accept-language")
            .map(|template| locale.accept_language(template, &persona.locale));
        Ok(value.map(|value| Field::new("accept-language", Bytes::from(value))))
    }

    /// The session's limiter bound to this lane.
    pub(crate) fn limiter(&self, inner: &Inner) -> Result<Option<(Limiter, String)>, Error> {
        match (&self.lane, &inner.limiter) {
            (None, _) => Ok(None),
            (Some(lane), Some((limiter, _))) => Ok(Some((limiter.clone(), lane.clone()))),
            (Some(_), None) => Err(Error::Conflict(
                "a lane needs a session with a limiter".to_owned(),
            )),
        }
    }
}
