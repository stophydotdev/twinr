use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use twinr_h2::{FieldName, H2Spec};
use twinr_tls::TlsSpec;

use crate::error::Error;
use crate::http1::is_token;
use crate::locale::Locale;

pub(crate) use subresources::names;
pub use subresources::{HeaderOrders, SubresourceKind, Subresources};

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
    /// How the browser sends an open page's own requests; `None` for a persona captured without
    /// them, which then sends none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subresources: Option<Subresources>,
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
    /// The template of a form submitted with `POST`, for a browser that orders it otherwise than
    /// [`navigation`](Self::navigation), as Safari leads with `accept`, `content-type` and
    /// `origin`. Empty when the browser sends both in one order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub navigation_post: Vec<(FieldName, Option<String>)>,
    /// Every header a navigation over HTTP/1.1 by TLS may send, in order, named and cased as the
    /// browser sends it, with its default value; `Host` is a `null` slot the session fills. Empty
    /// for a persona captured before twinr recorded HTTP/1.1, which then cannot speak it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http1: Vec<(String, Option<String>)>,
    /// The same over plain `http` to an origin that is not potentially trustworthy, where the
    /// browser sends no client hints and no `sec-fetch-*`, and offers fewer content codings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http1_insecure: Vec<(String, Option<String>)>,
    /// [`http1`](Self::http1) for a form submitted with `POST`, for a browser that orders it
    /// otherwise. Empty when `POST` follows `http1`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http1_post: Vec<(String, Option<String>)>,
    /// [`http1_insecure`](Self::http1_insecure) for a form submitted with `POST`, for a browser
    /// that orders it otherwise. Empty when `POST` follows `http1_insecure`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http1_insecure_post: Vec<(String, Option<String>)>,
    /// Every header a WebSocket handshake may send, in order, named and cased as the browser
    /// sends it. A `null` slot takes the value [`http1`](Self::http1) or
    /// [`http1_insecure`](Self::http1_insecure) gives that header, or the session's own. Empty
    /// for a persona whose handshake was not captured, which then opens no WebSocket.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub websocket: Vec<(String, Option<String>)>,
}

impl Persona {
    /// Reads a persona file and checks that it agrees with itself.
    ///
    /// # Errors
    ///
    /// [`Error::PersonaJson`] if `text` is not persona JSON, [`Error::InvalidPersona`] if a
    /// template names a header twice, sends a `cookie` or `authorization` by default, lacks a slot
    /// for a client hint or a form header, or its `accept-language` does not prefer the locale; if
    /// an order of a page's own requests names a header twice or lacks one it needs; or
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
        if !self.headers.navigation_post.is_empty() {
            let post = self.headers.navigation_post.iter();
            let post = post.map(|(name, value)| (name.as_str(), value.as_deref()));
            self.check_template("navigation_post", post.collect(), true)?;
        }
        self.check_http1("http1", &self.headers.http1, true)?;
        self.check_http1("http1_insecure", &self.headers.http1_insecure, false)?;
        self.check_http1("http1_post", &self.headers.http1_post, true)?;
        self.check_http1(
            "http1_insecure_post",
            &self.headers.http1_insecure_post,
            false,
        )?;
        if let Some(sent) = &self.subresources {
            sent.check(&self.headers)?;
        }
        self.check_websocket()
    }

    fn check_websocket(&self) -> Result<(), String> {
        let slots = &self.headers.websocket;
        if slots.is_empty() {
            return Ok(());
        }
        let unfit = |(name, value): &&(String, Option<String>)| {
            let named = slots
                .iter()
                .filter(|(slot, _)| slot.eq_ignore_ascii_case(name));
            named.count() > 1 || !fits_http1(&(name.as_str(), value.as_deref()))
        };
        if let Some((name, _)) = slots.iter().find(unfit) {
            return Err(format!("the websocket template cannot send {name}"));
        }
        let open = |name: &str| {
            let mut named = slots.iter();
            named.any(|(slot, value)| slot.eq_ignore_ascii_case(name) && value.is_none())
        };
        let required = ["host", "origin", "cookie", "sec-websocket-key"];
        let missing = required.into_iter().find(|name| !open(name));
        missing.map_or(Ok(()), |name| {
            Err(format!("the websocket template has no {name} slot"))
        })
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

mod subresources;
#[cfg(test)]
mod tests;
