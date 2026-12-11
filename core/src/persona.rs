use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use twinr_h2::{FieldName, H2Spec};
use twinr_tls::TlsSpec;

use crate::error::Error;
use crate::http1::is_token;
use crate::locale::Locale;

const CREDENTIALS: [&str; 3] = ["cookie", "authorization", "proxy-authorization"];

/// One browser identity, as the files in `profiles/` record what a real browser release sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Persona {
    /// The persona's name, such as `chrome-156-linux`.
    pub name: String,
    /// The browser, such as `chrome`.
    pub browser: String,
    /// The version the browser reports, such as `156.0.0.0`.
    pub version: String,
    /// The exact build captured, as its `--version` prints it, such as
    /// `Chromium 156.0.8078.129`.
    pub build: String,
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
    /// Every header a navigation over HTTP/1.1 by TLS may send, in order, named and cased as the
    /// browser sends it, with its default value; `Host` is a `null` slot the session fills. Empty
    /// for a persona captured before twinr recorded HTTP/1.1, which then cannot speak it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http1: Vec<(String, Option<String>)>,
    /// The same over plain `http` to an origin that is not potentially trustworthy, where the
    /// browser sends no client hints and no `sec-fetch-*`, and offers fewer content codings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http1_insecure: Vec<(String, Option<String>)>,
}

impl Persona {
    /// Reads a persona file and checks that it agrees with itself.
    ///
    /// # Errors
    ///
    /// [`Error::PersonaJson`] if `text` is not persona JSON, [`Error::InvalidPersona`] if a
    /// template names a header twice, sends a `cookie` or `authorization` by default, lacks a slot
    /// for a client hint or a form header, or its `accept-language` does not prefer the locale; or
    /// if an HTTP/1.1 template names a header HTTP/1.1 cannot carry, has a value that would break
    /// its line, or lacks a `Host` slot.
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

    pub(crate) fn client_hint(&self, name: &[u8]) -> Option<&str> {
        let hints = &self.headers.client_hints;
        let (_, value) = hints
            .iter()
            .find(|(hint, _)| hint.as_str().as_bytes() == name)?;
        Some(value)
    }

    fn check(&self) -> Result<(), String> {
        let navigation = self.headers.navigation.iter();
        let navigation = navigation.map(|(name, value)| (name.as_str(), value.as_deref()));
        self.check_template("navigation", navigation.collect(), true)?;
        self.check_http1("http1", &self.headers.http1, true)?;
        self.check_http1("http1_insecure", &self.headers.http1_insecure, false)
    }

    /// Checks an HTTP/1.1 template, `secure` when it is sent client hints; an empty one is a
    /// persona that cannot speak HTTP/1.1 there.
    fn check_http1(
        &self,
        kind: &str,
        template: &[(String, Option<String>)],
        secure: bool,
    ) -> Result<(), String> {
        let slots: Vec<(&str, Option<&str>)> = template
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_deref()))
            .collect();
        if slots.is_empty() {
            return Ok(());
        }
        if let Some((name, value)) = slots.iter().find(|slot| !fits_http1(slot)) {
            return Err(format!("the {kind} template cannot send {name}: {value:?}"));
        }
        if !slots.contains(&("Host", None)) {
            return Err(format!("the {kind} template has no Host slot"));
        }
        self.check_template(kind, slots, secure)
    }

    /// Checks one template: names matched without case, a client hint slot needed only where the
    /// browser sends hints.
    fn check_template(
        &self,
        kind: &str,
        slots: Vec<(&str, Option<&str>)>,
        hinted: bool,
    ) -> Result<(), String> {
        let lowered: Vec<(String, Option<&str>)> = slots
            .into_iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value))
            .collect();
        let mut named = HashSet::new();
        if let Some((name, _)) = lowered.iter().find(|(name, _)| !named.insert(name)) {
            return Err(format!("the {kind} template lists {name} twice"));
        }
        let credential = |(name, value): &&(String, Option<&str>)| {
            value.is_some() && CREDENTIALS.contains(&name.as_str())
        };
        if let Some((name, _)) = lowered.iter().find(credential) {
            return Err(format!("the {kind} template sends {name} by default"));
        }
        let placed = |name: &str| lowered.contains(&(name.to_owned(), None));
        let hints = self.headers.client_hints.iter().filter(|_| hinted);
        let mut extras = hints.chain(&self.headers.post);
        if let Some((name, _)) = extras.find(|(name, _)| !placed(name.as_str())) {
            let name = name.as_str();
            return Err(format!("{name} has no null slot in the {kind} template"));
        }
        let language = lowered.iter().find(|(name, _)| name == "accept-language");
        match language.and_then(|(_, value)| *value) {
            Some(value) if !self.locale.leads(value) => Err(format!(
                "{kind} accept-language {value:?} does not prefer the locale {}",
                self.locale
            )),
            _ => Ok(()),
        }
    }
}

/// Whether HTTP/1.1 can carry the slot: a token for a name, and a value without CR, LF or NUL.
fn fits_http1((name, value): &(&str, Option<&str>)) -> bool {
    let line = |text: &str| !text.contains(['\r', '\n', '\0']);
    is_token(name.as_bytes()) && value.is_none_or(line)
}

#[cfg(test)]
mod tests {
    use crate::persona::Persona;
    use crate::tests::chromium;
    use crate::{Browser, Error, Os};

    #[test]
    fn the_chromium_persona_loads_and_round_trips() {
        let persona = chromium();
        assert_eq!(persona.name, "chrome-156-linux");
        let json = serde_json::to_string(&persona).unwrap();
        assert_eq!(Persona::from_json(&json).unwrap(), persona);
        let misspelled = json.replacen("\"timezone\"", "\"time_zone\"", 1);
        let failed = Persona::from_json(&misspelled);
        assert!(matches!(failed, Err(Error::PersonaJson(_))), "{failed:?}");
    }

    #[test]
    fn contradictory_personas_fail_to_load() {
        let json = serde_json::to_string(&chromium()).unwrap();
        for (slot, edited) in [
            ("\"locale\":\"en-US\"", "\"locale\":\"de-DE\""),
            ("[\"origin\",null]", "[\"cookie\",null]"),
            (
                "\"accept-language\",\"en-US",
                "\"accept-language\",\"en-US;q=0",
            ),
            ("[\"sec-ch-ua-arch\",null]", "[\"sec-ch-ua-arch\",\"x86\"]"),
            ("[\"cookie\",null]", "[\"cookie\",\"a=1\"]"),
            ("[\"origin\",null]", "[\"authorization\",\"Basic eA==\"]"),
            (
                "[\"origin\",null]",
                "[\"proxy-authorization\",\"Basic eA==\"]",
            ),
        ] {
            let persona = json.replacen(slot, edited, 1);
            assert_ne!(persona, json);
            let failed = Persona::from_json(&persona);
            assert!(
                matches!(failed, Err(Error::InvalidPersona(_))),
                "{edited}: {failed:?}"
            );
        }
    }

    type Edit = (&'static str, fn(&mut Persona));

    fn slot(name: &str, value: Option<&str>) -> (String, Option<String>) {
        (name.to_owned(), value.map(str::to_owned))
    }

    fn host_twice(persona: &mut Persona) {
        persona.headers.http1.push(slot("host", None));
    }

    fn no_host(persona: &mut Persona) {
        persona
            .headers
            .http1_insecure
            .retain(|(name, _)| name != "Host");
    }

    fn split_value(persona: &mut Persona) {
        persona.headers.http1.push(slot("X-A", Some("1\r\nX-B: 2")));
    }

    fn spaced_name(persona: &mut Persona) {
        persona.headers.http1.push(slot("X A", None));
    }

    fn cookie_default(persona: &mut Persona) {
        let cookie = persona
            .headers
            .http1
            .iter_mut()
            .find(|(name, _)| name == "Cookie");
        *cookie.unwrap() = slot("Cookie", Some("a=1"));
    }

    fn no_hint_slot(persona: &mut Persona) {
        persona
            .headers
            .http1
            .retain(|(name, _)| name != "sec-ch-ua-arch");
    }

    #[test]
    fn contradictory_http1_templates_fail_to_load() {
        let chrome = crate::catalog::persona(Browser::Chrome, Os::Linux, Some(159)).unwrap();
        assert!(!chrome.headers.http1.is_empty() && !chrome.headers.http1_insecure.is_empty());
        let edits: [Edit; 6] = [
            ("lists host twice", host_twice),
            ("no Host slot", no_host),
            ("cannot send", split_value),
            ("cannot send", spaced_name),
            ("sends cookie", cookie_default),
            ("sec-ch-ua-arch has no null slot", no_hint_slot),
        ];
        for (reason, edit) in edits {
            let mut persona = chrome.clone();
            edit(&mut persona);
            let json = serde_json::to_string(&persona).unwrap();
            let failed = Persona::from_json(&json);
            let refused = |why: &String| why.contains(reason);
            assert!(
                matches!(&failed, Err(Error::InvalidPersona(why)) if refused(why)),
                "{reason}: {failed:?}"
            );
        }
        let mut insecure = chrome;
        insecure
            .headers
            .http1_insecure
            .retain(|(name, _)| !name.starts_with("sec-ch-ua"));
        Persona::from_json(&serde_json::to_string(&insecure).unwrap()).unwrap();
    }
}
