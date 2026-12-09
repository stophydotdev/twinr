//! [`SessionBuilder`]: one persona, and the few settings that may differ from it without
//! contradicting it.

use std::time::Duration;

use bytes::Bytes;
use twinr_tls::{Gap, Roots, TlsConnector, TlsSpec};

use crate::error::Error;
use crate::headers::Slot;
use crate::limits::Limits;
use crate::locale::Locale;
use crate::persona::{HeaderSlot, Persona};
use crate::proxy::Proxy;
use crate::session::{Session, Settings};

/// The Fetch standard's redirect limit, which Chrome and Firefox both keep.
const FETCH_REDIRECT_LIMIT: usize = 20;

const ACCEPT_LANGUAGE: &str = "accept-language";

/// Builds a [`Session`]. Every setting must agree with the persona: a contradiction fails
/// [`build`](Self::build) instead of being fixed silently. Its `Debug` output never shows proxy
/// credentials.
#[derive(Debug)]
pub struct SessionBuilder {
    persona: Persona,
    roots: Roots,
    proxy: Result<Option<Proxy>, Error>,
    locale: Option<String>,
    accept_language: Option<String>,
    accepted_gaps: Vec<Gap>,
    max_redirects: usize,
    limits: Limits,
}

impl SessionBuilder {
    pub(crate) fn new(persona: Persona) -> Self {
        Self {
            persona,
            roots: Roots::System,
            proxy: Ok(None),
            locale: None,
            accept_language: None,
            accepted_gaps: Vec::new(),
            max_redirects: FETCH_REDIRECT_LIMIT,
            limits: Limits::default(),
        }
    }

    /// Sends every connection through an `http://[user:password@]host:port` proxy with `CONNECT`.
    /// The URL is read here and only its host and port are kept in the clear; a URL twinr cannot
    /// use fails [`build`](Self::build).
    #[must_use]
    pub fn proxy(mut self, url: impl AsRef<str>) -> Self {
        self.proxy = Proxy::parse(url.as_ref()).map(Some);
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
    ///
    /// The ClientHello then differs from the browser's, and so do the fingerprints taken from it.
    /// Chromium 156 needs ALPS (`0x44cd`) and `trust_anchors` (`0xca34`) accepted, which stock
    /// BoringSSL cannot send, so its JA4 starts `t13d1515h2` where Chrome's starts `t13d1517h2`,
    /// its extension hash and JA3 differ too, and a server that checks for either extension can
    /// tell. Sending them needs a patched BoringSSL; until then this is a known, visible gap.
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

    /// The most bytes a response body may take, both as it arrives and after each content coding
    /// is undone; 64 MiB by default. A larger body fails with [`Error::BodyTooLarge`].
    #[must_use]
    pub const fn max_body_size(mut self, bytes: usize) -> Self {
        self.limits.max_body = bytes;
        self
    }

    /// How long TCP, the proxy's `CONNECT` and the TLS handshake may take together; 30 seconds
    /// by default. A slower dial fails with [`Error::ConnectTimeout`].
    #[must_use]
    pub const fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.limits.connect_timeout = timeout;
        self
    }

    /// How long one [`send`](crate::RequestBuilder::send) may take, from the first byte to the
    /// decoded final body, waiting for a connection and every redirect included; 120 seconds by
    /// default. A slower request fails with [`Error::Timeout`].
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.limits.timeout = timeout;
        self
    }

    /// How many connections the session keeps open for reuse, one per origin; 256 by default.
    /// Past it, the least recently used one closes once its requests finish.
    #[must_use]
    pub const fn max_connections(mut self, connections: usize) -> Self {
        self.limits.max_connections = connections;
        self
    }

    /// How long a connection may go unused before the session closes it; 5 minutes by default.
    /// A connection counts as used when a request takes it, so one request that outlasts this,
    /// with a longer [`timeout`](Self::timeout), leaves the pool and the next request dials anew.
    #[must_use]
    pub const fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.limits.idle_timeout = timeout;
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
        Ok(Session::new(Settings {
            persona: self.persona,
            locale,
            template,
            connector,
            proxy: self.proxy?,
            max_redirects: self.max_redirects,
            limits: self.limits,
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
