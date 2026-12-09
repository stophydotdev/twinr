//! [`Persona`]: one browser identity as data, loaded from a persona JSON file.

use serde::{Deserialize, Serialize};
use twinr_h2::{FieldName, H2Spec};
use twinr_tls::TlsSpec;

use crate::error::Error;
use crate::locale::Locale;

/// One browser identity: everything a server can see of it, as data.
///
/// Persona files live in `personas/`, one per browser release and platform, written from what the
/// real browser sent. A session holds one persona for life.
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
    /// The IANA time zone, such as `America/New_York`. No twinr request shows it; a browser
    /// running the page's JavaScript does.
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
    /// A top-level navigation: every header the browser may send, in the order it sends them.
    pub navigation: Vec<HeaderSlot>,
}

/// One header in a template, written `["name", "value"]`, or `["name", null]` for a header the
/// browser sends only sometimes, such as `cookie` or `referer`, which marks where it goes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    from = "(FieldName, Option<String>)",
    into = "(FieldName, Option<String>)"
)]
pub struct HeaderSlot {
    /// The header name.
    pub name: FieldName,
    /// The value sent by default; `None` sends nothing unless the request sets one.
    pub value: Option<String>,
}

impl From<(FieldName, Option<String>)> for HeaderSlot {
    fn from((name, value): (FieldName, Option<String>)) -> Self {
        Self { name, value }
    }
}

impl From<HeaderSlot> for (FieldName, Option<String>) {
    fn from(slot: HeaderSlot) -> Self {
        (slot.name, slot.value)
    }
}

impl Persona {
    /// Reads a persona file and checks that it agrees with itself.
    ///
    /// # Errors
    ///
    /// [`Error::PersonaJson`] if `text` is not persona JSON, [`Error::InvalidPersona`] if a
    /// template names a header twice or its `accept-language` does not prefer the locale.
    pub fn from_json(text: &str) -> Result<Self, Error> {
        let persona: Self = serde_json::from_str(text).map_err(Error::PersonaJson)?;
        persona.check()?;
        Ok(persona)
    }

    /// The navigation template's default value for `name`.
    #[must_use]
    pub fn navigation_header(&self, name: &str) -> Option<&str> {
        self.headers
            .navigation
            .iter()
            .find(|slot| slot.name.as_str() == name)
            .and_then(|slot| slot.value.as_deref())
    }

    fn check(&self) -> Result<(), Error> {
        let template = &self.headers.navigation;
        let repeated = template.iter().enumerate().find(|(index, slot)| {
            template
                .iter()
                .skip(index + 1)
                .any(|later| later.name == slot.name)
        });
        if let Some((_, slot)) = repeated {
            return Err(Error::InvalidPersona(format!(
                "the navigation template lists {} twice",
                slot.name.as_str()
            )));
        }
        match self.navigation_header("accept-language") {
            Some(value) if !self.locale.leads(value) => Err(Error::InvalidPersona(format!(
                "accept-language {value:?} does not prefer the locale {}",
                self.locale
            ))),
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
        assert_eq!(persona.locale.as_str(), "en-US");
        let json = serde_json::to_string(&persona).unwrap();
        assert_eq!(Persona::from_json(&json).unwrap(), persona);
    }

    #[test]
    fn misspelled_or_contradictory_personas_fail_to_load() {
        let misspelled = CHROMIUM_156.replacen("\"timezone\"", "\"time_zone\"", 1);
        assert!(matches!(
            Persona::from_json(&misspelled),
            Err(Error::PersonaJson(_))
        ));
        let german = CHROMIUM_156.replacen("\"locale\": \"en-US\"", "\"locale\": \"de-DE\"", 1);
        assert!(matches!(
            Persona::from_json(&german),
            Err(Error::InvalidPersona(_))
        ));
        let twice = CHROMIUM_156.replacen("[\"origin\", null]", "[\"cookie\", null]", 1);
        assert!(matches!(
            Persona::from_json(&twice),
            Err(Error::InvalidPersona(_))
        ));
    }
}
