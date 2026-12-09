//! [`Persona`]: one browser identity as data, loaded from a persona JSON file.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use twinr_h2::{FieldName, H2Spec};
use twinr_tls::TlsSpec;

use crate::error::Error;
use crate::locale::Locale;

/// Template headers that carry credentials: a persona may place them but never send a default.
const CREDENTIALS: [&str; 3] = ["cookie", "authorization", "proxy-authorization"];

/// One browser identity, as the files in `personas/` record what a real browser release sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Persona {
    /// The persona's name, such as `chromium-156-linux`.
    pub name: String,
    /// The browser, such as `chromium`.
    pub browser: String,
    /// The version the browser reports, such as `156.0.0.0`.
    pub version: String,
    /// The operating system, such as `linux`.
    pub platform: String,
    /// The browser's language. The template's `accept-language` must prefer it.
    pub locale: Locale,
    /// The IANA time zone, such as `America/New_York`. Only a page's JavaScript would show it.
    pub timezone: String,
    /// The ClientHello.
    pub tls: TlsSpec,
    /// The HTTP/2 connection and every request's frames.
    pub h2: H2Spec,
    /// Request header templates.
    pub headers: HeaderTemplates,
}

/// The headers the browser sends, per kind of request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderTemplates {
    /// Every header a top-level navigation may send, in order, with its default value. A `null`
    /// value marks where a header sent only sometimes goes, such as `cookie` or `referer`.
    pub navigation: Vec<(FieldName, Option<String>)>,
    /// The client hints a server can ask for with `Accept-CH`, such as `sec-ch-ua-arch`, with the
    /// values the browser sends. Each has a `null` slot in the navigation template.
    #[serde(default)]
    pub client_hints: Vec<(FieldName, String)>,
    /// Headers a form submission with `POST` adds, such as Chrome's `cache-control: max-age=0`.
    /// Each has a `null` slot in the navigation template.
    #[serde(default)]
    pub post: Vec<(FieldName, String)>,
}

impl Persona {
    /// Reads a persona file and checks that it agrees with itself.
    ///
    /// # Errors
    ///
    /// [`Error::PersonaJson`] if `text` is not persona JSON, [`Error::InvalidPersona`] if a
    /// template names a header twice, sends a `cookie` or `authorization` by default, lacks a slot
    /// for a client hint or a form header, or its `accept-language` does not prefer the locale.
    pub fn from_json(text: &str) -> Result<Self, Error> {
        let persona: Self = serde_json::from_str(text).map_err(Error::PersonaJson)?;
        persona.check().map_err(Error::InvalidPersona)?;
        Ok(persona)
    }

    /// The navigation template's default value for `name`.
    #[must_use]
    pub fn navigation_header(&self, name: &str) -> Option<&str> {
        let template = &self.headers.navigation;
        let (_, value) = template.iter().find(|(slot, _)| slot.as_str() == name)?;
        value.as_deref()
    }

    /// The value the persona sends for the client hint `name`, once a server asks for it.
    pub(crate) fn client_hint(&self, name: &[u8]) -> Option<&str> {
        let hints = &self.headers.client_hints;
        let (_, value) = hints
            .iter()
            .find(|(hint, _)| hint.as_str().as_bytes() == name)?;
        Some(value)
    }

    fn check(&self) -> Result<(), String> {
        let template = &self.headers.navigation;
        let mut named = HashSet::new();
        if let Some((name, _)) = template.iter().find(|(name, _)| !named.insert(name)) {
            let name = name.as_str();
            return Err(format!("the navigation template lists {name} twice"));
        }
        let credential = |(name, value): &&(FieldName, Option<String>)| {
            value.is_some() && CREDENTIALS.contains(&name.as_str())
        };
        if let Some((name, _)) = template.iter().find(credential) {
            let name = name.as_str();
            return Err(format!("the navigation template sends {name} by default"));
        }
        let placed = |name: &FieldName| template.contains(&(name.clone(), None));
        let mut extras = self.headers.client_hints.iter().chain(&self.headers.post);
        if let Some((name, _)) = extras.find(|(name, _)| !placed(name)) {
            return Err(format!(
                "{} has no null slot in the navigation template",
                name.as_str()
            ));
        }
        match self.navigation_header("accept-language") {
            Some(value) if !self.locale.leads(value) => Err(format!(
                "accept-language {value:?} does not prefer the locale {}",
                self.locale
            )),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::Error;
    use crate::persona::Persona;
    use crate::tests::CHROMIUM_156;

    #[test]
    fn the_chromium_persona_loads_and_round_trips() {
        let persona = Persona::from_json(CHROMIUM_156).unwrap();
        assert_eq!(persona.name, "chromium-156-linux");
        let json = serde_json::to_string(&persona).unwrap();
        assert_eq!(Persona::from_json(&json).unwrap(), persona);
        let misspelled = CHROMIUM_156.replacen("\"timezone\"", "\"time_zone\"", 1);
        let failed = Persona::from_json(&misspelled);
        assert!(matches!(failed, Err(Error::PersonaJson(_))), "{failed:?}");
    }

    #[test]
    fn contradictory_personas_fail_to_load() {
        for (slot, edited) in [
            ("\"locale\": \"en-US\"", "\"locale\": \"de-DE\""),
            ("[\"origin\", null]", "[\"cookie\", null]"),
            (
                "\"accept-language\", \"en-US",
                "\"accept-language\", \"en-US;q=0",
            ),
            (
                "[\"sec-ch-ua-arch\", null]",
                "[\"sec-ch-ua-arch\", \"x86\"]",
            ),
            ("[\"cookie\", null]", "[\"cookie\", \"a=1\"]"),
            ("[\"origin\", null]", "[\"authorization\", \"Basic eA==\"]"),
            (
                "[\"origin\", null]",
                "[\"proxy-authorization\", \"Basic eA==\"]",
            ),
        ] {
            let persona = CHROMIUM_156.replacen(slot, edited, 1);
            assert_ne!(persona, CHROMIUM_156);
            let failed = Persona::from_json(&persona);
            assert!(
                matches!(failed, Err(Error::InvalidPersona(_))),
                "{edited}: {failed:?}"
            );
        }
    }
}
