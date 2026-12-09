//! `Accept-CH`: the client hints each origin asked for, sent on later navigations to it.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use twinr_h2::Field;
use url::Url;

use crate::persona::Persona;

/// The hints each origin asked for, by origin.
///
/// A response's `accept-ch` replaces what its origin asked for before; an empty one clears it, and
/// a response without one leaves it, as Chrome persists `Accept-CH` per origin. Only the hints the
/// persona has values for go out, each in its template slot. Inferred from Chromium's
/// `ParseAndPersistAcceptCHForNavigation`: the hints persist from every response of a navigation,
/// redirects included. Not modelled: `Critical-CH` retries, Permissions Policy delegation, and
/// hints other than the user-agent ones, such as `DPR` or `Viewport-Width`, which twinr cannot know.
#[derive(Debug, Default)]
pub(crate) struct AcceptCh(Mutex<HashMap<String, Vec<String>>>);

impl AcceptCh {
    /// Keeps the hints `headers`, a response from `url`, ask for.
    pub(crate) fn remember(&self, url: &Url, headers: &[Field]) {
        let mut values = headers
            .iter()
            .filter(|field| field.name == "accept-ch")
            .peekable();
        if values.peek().is_none() {
            return;
        }
        let hints = values
            .filter_map(|field| std::str::from_utf8(&field.value).ok())
            .flat_map(|value| value.split(','))
            .map(|hint| hint.trim().to_ascii_lowercase())
            .filter(|hint| !hint.is_empty())
            .collect();
        let origin = url.origin().ascii_serialization();
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(origin, hints);
    }

    /// The hint fields a navigation to `url` sends: each one its origin asked for that `persona`
    /// has a value for.
    pub(crate) fn fields(&self, url: &Url, persona: &Persona) -> Vec<Field> {
        let asked = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(hints) = asked.get(&url.origin().ascii_serialization()) else {
            return Vec::new();
        };
        hints
            .iter()
            .filter_map(|hint| {
                let value = persona.client_hint(hint.as_bytes())?;
                Some(Field::new(hint.clone(), value.to_owned()))
            })
            .collect()
    }
}
