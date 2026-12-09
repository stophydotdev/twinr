//! [`SessionBuilder`]: one persona, and the few settings that may differ from it without
//! contradicting it.

use bytes::Bytes;
use twinr_tls::{Gap, Roots, TlsConnector, TlsSpec};

use crate::error::Error;
use crate::headers::Slot;
use crate::locale::Locale;
use crate::persona::{HeaderSlot, Persona};
use crate::proxy::Proxy;
use crate::session::{Session, Settings};

/// The Fetch standard's redirect limit, which Chrome and Firefox both keep.
const FETCH_REDIRECT_LIMIT: usize = 20;

const ACCEPT_LANGUAGE: &str = "accept-language";

/// Builds a [`Session`]. Every setting must agree with the persona: a contradiction fails
/// [`build`](Self::build) instead of being fixed silently.
#[derive(Debug)]
pub struct SessionBuilder {
    persona: Persona,
    roots: Roots,
    proxy: Option<String>,
    locale: Option<String>,
    accept_language: Option<String>,
    accepted_gaps: Vec<Gap>,
    max_redirects: usize,
}

impl SessionBuilder {
    pub(crate) fn new(persona: Persona) -> Self {
        Self {
            persona,
            roots: Roots::System,
            proxy: None,
            locale: None,
            accept_language: None,
            accepted_gaps: Vec::new(),
            max_redirects: FETCH_REDIRECT_LIMIT,
        }
    }

    /// Sends every connection through an `http://[user:password@]host:port` proxy with `CONNECT`.
    #[must_use]
    pub fn proxy(mut self, url: impl Into<String>) -> Self {
        self.proxy = Some(url.into());
        self
    }

    /// The certificates trusted as roots; the system's by default.
    #[must_use]
    pub fn roots(mut self, roots: Roots) -> Self {
        self.roots = roots;
        self
    }

    /// The browser's language, such as `de-DE`, in place of the persona's. `accept-language`
    /// follows it in the persona's shape: `en-US,en;q=0.9` becomes `de-DE,de;q=0.9`.
    #[must_use]
    pub fn locale(mut self, tag: impl Into<String>) -> Self {
        self.locale = Some(tag.into());
        self
    }

    /// An exact `accept-language`. It must prefer the session's locale, so set
    /// [`locale`](Self::locale) too when it is not the persona's.
    #[must_use]
    pub fn accept_language(mut self, value: impl Into<String>) -> Self {
        self.accept_language = Some(value.into());
        self
    }

    /// Lets the session run although stock BoringSSL cannot send these parts of the persona's
    /// ClientHello. Only [`Gap::MissingExtension`] can be accepted: the session leaves that
    /// extension out and sends the rest exactly. Any gap not listed still fails the build.
    #[must_use]
    pub fn accept_tls_gaps(mut self, gaps: impl IntoIterator<Item = Gap>) -> Self {
        self.accepted_gaps.extend(gaps);
        self
    }

    /// How many redirects one request follows before failing; 20 by default.
    #[must_use]
    pub const fn max_redirects(mut self, max: usize) -> Self {
        self.max_redirects = max;
        self
    }

    /// Builds the session.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidLocale`] or [`Error::Conflict`] when the locale settings contradict each
    /// other or the persona, [`Error::Tls`] when the ClientHello has a gap not accepted,
    /// [`Error::InvalidProxy`] for a proxy URL twinr cannot use.
    pub fn build(self) -> Result<Session, Error> {
        let (locale, template) = self.template()?;
        let connector = connector(&self.persona.tls, &self.roots, &self.accepted_gaps)?;
        let proxy = self.proxy.as_deref().map(Proxy::parse).transpose()?;
        Ok(Session::new(Settings {
            persona: self.persona,
            locale,
            template,
            connector,
            proxy,
            max_redirects: self.max_redirects,
        }))
    }

    fn template(&self) -> Result<(Locale, Vec<Slot>), Error> {
        let persona_locale = &self.persona.locale;
        let locale = match &self.locale {
            Some(tag) => Locale::new(tag.clone())?,
            None => persona_locale.clone(),
        };
        let sent = self.persona.navigation_header(ACCEPT_LANGUAGE);
        let accept_language = match (&self.accept_language, sent) {
            (Some(given), _) if !locale.leads(given) => {
                return Err(Error::Conflict(format!(
                    "accept-language {given:?} does not prefer the locale {locale}"
                )));
            }
            (Some(_), None) => {
                return Err(Error::Conflict(format!(
                    "persona {} never sends accept-language",
                    self.persona.name
                )));
            }
            (Some(given), Some(_)) => Some(given.clone()),
            (None, Some(template)) => Some(locale.accept_language(template, persona_locale)),
            (None, None) => None,
        };
        let template = self
            .persona
            .headers
            .navigation
            .iter()
            .map(|header| slot(header, accept_language.as_deref()))
            .collect();
        Ok((locale, template))
    }
}

/// The session's slot for a template header, with its `accept-language` in place.
fn slot(header: &HeaderSlot, accept_language: Option<&str>) -> Slot {
    let mut slot = Slot::from(header);
    if header.name.as_str() == ACCEPT_LANGUAGE {
        slot.value = accept_language.map(|value| Bytes::copy_from_slice(value.as_bytes()));
    }
    slot
}

/// The connector for `spec`, leaving out each extension that is an accepted gap.
fn connector(spec: &TlsSpec, roots: &Roots, accepted: &[Gap]) -> Result<TlsConnector, Error> {
    let gaps = match TlsConnector::new(spec, roots) {
        Err(twinr_tls::Error::Unsupported(gaps)) => gaps,
        built => return built.map_err(Error::Tls),
    };
    let refused: Vec<Gap> = gaps
        .iter()
        .filter(|gap| !accepted.contains(gap))
        .cloned()
        .collect();
    if !refused.is_empty() {
        return Err(Error::Tls(twinr_tls::Error::Unsupported(refused)));
    }
    let mut sendable = spec.clone();
    for gap in &gaps {
        let Gap::MissingExtension(kind) = gap else {
            return Err(Error::Conflict(format!(
                "a session can only leave an extension out, not accept: {gap}"
            )));
        };
        sendable
            .extensions
            .retain(|extension| extension.kind() != *kind);
    }
    TlsConnector::new(&sendable, roots).map_err(Error::Tls)
}

#[cfg(test)]
mod tests;
