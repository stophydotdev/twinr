use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use twinr_tls::{Extension, Gap, Padding, Roots, TlsConnector, TlsSpec};

use crate::catalog::{self, Browser, Os};
use crate::cookies::Jar;
use crate::error::Error;
use crate::locale::Locale;
use crate::navigation::AcceptCh;
use crate::persona::Persona;
use crate::pool::Pool;
use crate::proxy::Proxy;
use crate::session::{Inner, Session, Template};

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) max_redirects: usize,
    pub(crate) max_body: usize,
    pub(crate) connect_timeout: Duration,
    pub(crate) timeout: Duration,
    pub(crate) max_connections: usize,
    pub(crate) idle_timeout: Duration,
}

/// Builds a [`Session`]. A setting that contradicts the persona fails [`build`](Self::build)
/// instead of being fixed silently. Its `Debug` output never shows proxy credentials.
#[derive(Debug)]
pub struct SessionBuilder {
    persona: Option<Persona>,
    browser: Option<Browser>,
    os: Option<Os>,
    version: Option<u16>,
    roots: Roots,
    proxy: Result<Option<Proxy>, Error>,
    locale: Option<String>,
    accept_language: Option<String>,
    accepted_gaps: Vec<Gap>,
    limits: Limits,
}

impl SessionBuilder {
    pub(crate) fn new() -> Self {
        Self {
            persona: None,
            browser: None,
            os: None,
            version: None,
            roots: Roots::System,
            proxy: Ok(None),
            locale: None,
            accept_language: None,
            accepted_gaps: Vec::new(),
            limits: Limits {
                max_redirects: 20,
                max_body: 64 * 1024 * 1024,
                connect_timeout: Duration::from_secs(30),
                timeout: Duration::from_secs(120),
                max_connections: 256,
                idle_timeout: Duration::from_secs(300),
            },
        }
    }

    /// The browser the session is, from the profiles twinr bundles. Needs [`os`](Self::os).
    #[must_use]
    pub const fn browser(mut self, browser: Browser) -> Self {
        self.browser = Some(browser);
        self
    }

    /// The operating system the browser runs on.
    #[must_use]
    pub const fn os(mut self, os: Os) -> Self {
        self.os = Some(os);
        self
    }

    /// The browser's major version, such as `159`; the newest bundled one when not set.
    #[must_use]
    pub const fn version(mut self, major: u16) -> Self {
        self.version = Some(major);
        self
    }

    /// A persona of your own, such as one read with [`Persona::from_json`], in place of a
    /// bundled browser.
    #[must_use]
    pub fn persona(mut self, persona: Persona) -> Self {
        self.persona = Some(persona);
        self
    }

    /// Sends every connection through an `http://[user:password@]host:port` proxy with `CONNECT`.
    /// A URL twinr cannot use fails [`build`](Self::build).
    ///
    /// The user and password go out as `Proxy-Authorization: Basic` on every `CONNECT`, before the
    /// proxy asks for them; Chrome sends its first `CONNECT` without them and adds them after the
    /// proxy answers 407. Only the proxy sees the difference, never the origin.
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

    /// An exact `accept-language`, which must prefer the session's locale.
    #[must_use]
    pub fn accept_language(mut self, value: impl Into<String>) -> Self {
        self.accept_language = Some(value.into());
        self
    }

    /// Lets the session send what stock BoringSSL can in place of what it cannot: leave out
    /// ClientHello extensions ([`Gap::MissingExtension`]) and the `padding` that fills a short
    /// ClientHello to 512 bytes ([`Gap::Padding`] for a profile that pads), and put GREASE first
    /// in `signature_algorithms` ([`Gap::SignatureAlgorithmsGrease`]). Any other gap, or one not
    /// listed, still fails the build.
    ///
    /// The ClientHello then differs from the browser's: without an extension JA4 counts one
    /// fewer, its extension hash and JA3 change, and a server that checks for the extension can
    /// tell; a ClientHello the browser would have padded is shorter than 512 bytes; the extra
    /// GREASE scheme leaves JA4 alone but not the bytes.
    #[must_use]
    pub fn accept_tls_gaps(mut self, gaps: impl IntoIterator<Item = Gap>) -> Self {
        self.accepted_gaps.extend(gaps);
        self
    }

    /// How many redirects one request follows; 20 by default, the Fetch standard's limit.
    #[must_use]
    pub const fn max_redirects(mut self, max: usize) -> Self {
        self.limits.max_redirects = max;
        self
    }

    /// The most bytes a body may take, as it arrives and after each content coding; 64 MiB by
    /// default. A larger body fails with [`Error::BodyTooLarge`].
    #[must_use]
    pub const fn max_body_size(mut self, bytes: usize) -> Self {
        self.limits.max_body = bytes;
        self
    }

    /// How long TCP, the proxy's `CONNECT` and the TLS handshake may take together; 30 seconds by
    /// default. A slower dial fails with [`Error::ConnectTimeout`].
    #[must_use]
    pub const fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.limits.connect_timeout = timeout;
        self
    }

    /// How long one [`send`](crate::RequestBuilder::send) may take, every redirect and the decoded
    /// body included; 120 seconds by default. A slower request fails with [`Error::Timeout`].
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.limits.timeout = timeout;
        self
    }

    /// How many connections the session keeps open, one per origin; 256 by default. Past it, the
    /// least recently used one closes once its requests finish.
    #[must_use]
    pub const fn max_connections(mut self, connections: usize) -> Self {
        self.limits.max_connections = connections;
        self
    }

    /// How long a connection may go unused before it closes; 5 minutes by default. A request
    /// that outlasts it, under a longer [`timeout`](Self::timeout), leaves its connection unpooled.
    #[must_use]
    pub const fn idle_timeout(mut self, timeout: Duration) -> Self {
        self.limits.idle_timeout = timeout;
        self
    }

    /// Builds the session.
    ///
    /// # Errors
    ///
    /// [`Error::NoBrowser`] or [`Error::NoOs`] when the identity is not chosen,
    /// [`Error::NoProfile`] for a version twinr does not bundle, [`Error::Conflict`] for both a
    /// persona and a browser, [`Error::InvalidLocale`] or [`Error::Conflict`] when the locale
    /// settings contradict each other or the persona, [`Error::Tls`] when the ClientHello has a
    /// gap not accepted, [`Error::InvalidProxy`] for a proxy URL twinr cannot use.
    pub fn build(mut self) -> Result<Session, Error> {
        let persona = self.identity()?;
        let (locale, template) = self.template(&persona)?;
        let connector = connector(&persona.tls, &self.roots, &self.accepted_gaps)?;
        let limits = self.limits;
        Ok(Session {
            inner: Arc::new(Inner {
                persona,
                locale,
                template,
                connector,
                proxy: self.proxy?,
                limits,
                pool: Pool::new(limits.max_connections, limits.idle_timeout),
                jar: Jar::default(),
                hints: AcceptCh::default(),
            }),
        })
    }

    fn identity(&mut self) -> Result<Persona, Error> {
        let chose_browser = self.browser.is_some() || self.os.is_some() || self.version.is_some();
        match (self.persona.take(), self.browser, self.os) {
            (Some(_), ..) if chose_browser => Err(Error::Conflict(
                "a session takes a persona or a browser, not both".to_owned(),
            )),
            (Some(persona), ..) => Ok(persona),
            (None, None, _) => Err(Error::NoBrowser),
            (None, Some(_), None) => Err(Error::NoOs),
            (None, Some(browser), Some(os)) => catalog::persona(browser, os, self.version),
        }
    }

    fn template(&self, persona: &Persona) -> Result<(Locale, Template), Error> {
        let locale = match &self.locale {
            Some(tag) => Locale::new(tag.clone())?,
            None => persona.locale.clone(),
        };
        let sent = persona.navigation_header("accept-language");
        let accept_language = match (&self.accept_language, sent) {
            (Some(given), _) if !locale.leads(given) => {
                let reason =
                    format!("accept-language {given:?} does not prefer the locale {locale}");
                return Err(Error::Conflict(reason));
            }
            (Some(_), None) => {
                let reason = format!("persona {} never sends accept-language", persona.name);
                return Err(Error::Conflict(reason));
            }
            (Some(given), Some(_)) => Some(given.clone()),
            (None, Some(template)) => Some(locale.accept_language(template, &persona.locale)),
            (None, None) => None,
        };
        let template = persona.headers.navigation.iter().map(|(name, value)| {
            let value = match name.as_str() {
                "accept-language" => accept_language.clone(),
                _ => value.clone(),
            };
            (
                Bytes::from(name.as_str().to_owned()),
                value.map(Bytes::from),
            )
        });
        Ok((locale, template.collect()))
    }
}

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
        if let Gap::MissingExtension(kind) = gap {
            let kept = |extension: &Extension| extension.kind() != *kind;
            sendable.extensions.retain(kept);
        } else if *gap == Gap::Padding && spec.padding == Padding::To512 {
            sendable.padding = Padding::Never;
        } else if *gap == Gap::SignatureAlgorithmsGrease {
            sendable.extensions.iter_mut().for_each(grease_schemes);
        } else {
            let reason = format!(
                "a session accepts only a missing extension, padding or GREASE scheme, not: {gap}"
            );
            return Err(Error::Conflict(reason));
        }
    }
    TlsConnector::new(&sendable, roots).map_err(Error::Tls)
}

fn grease_schemes(extension: &mut Extension) {
    if let Extension::SignatureAlgorithms { grease, .. } = extension {
        *grease = true;
    }
}

#[cfg(test)]
mod tests;
