use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Once};
use std::thread;
use std::time::Duration;

use twinr_tls::{Gap, Roots};

use crate::address::PrivateAddresses;
use crate::budget::BodyBudget;
use crate::catalog::{self, Browser, Os};
use crate::error::Error;
use crate::hints::{AcceptCh, HintMemory};
use crate::http1;
use crate::limiter::Limiter;
use crate::locale::Locale;
use crate::persona::Persona;
use crate::pool::Pool;
use crate::proxy::Proxy;
use crate::resolver::{Names, Resolver};
use crate::session::{Inner, Session, Template};
use agent::Agent;
pub(crate) use limits::Limits;
use tls::connector;

/// Builds a [`Session`]. A setting that contradicts the persona fails [`build`](Self::build)
/// instead of being fixed silently. Its `Debug` output never shows proxy credentials.
#[derive(Debug)]
pub struct SessionBuilder {
    persona: Option<Persona>,
    browser: Option<Browser>,
    os: Option<Os>,
    version: Option<u16>,
    agent: Agent,
    roots: Roots,
    proxy: Result<Option<Proxy>, Error>,
    locale: Option<String>,
    accept_language: Option<String>,
    accepted_gaps: Vec<Gap>,
    private_addresses: PrivateAddresses,
    resolver: Option<Resolver>,
    pins: HashMap<String, Arc<[IpAddr]>>,
    direct_policy: Option<crate::address::DirectPolicy>,
    limits: Limits,
    body_budget: Option<BodyBudget>,
    limiter: Option<(Limiter, String)>,
    hint_memory: Option<HintMemory>,
}

/// Set once the first session built in this process has started parsing the trust anchors and the
/// Chrome Root Store and building the verdict automaton on their own thread, while its first
/// connection is dialed.
static WARMED: Once = Once::new();

fn warm() {
    twinr_tls::warm_anchors();
    twinr_tls::warm_roots();
    crate::verdict::warm();
}

impl SessionBuilder {
    pub(crate) fn new() -> Self {
        Self {
            persona: None,
            browser: None,
            os: None,
            version: None,
            agent: Agent::default(),
            roots: Roots::Chrome,
            proxy: Ok(None),
            locale: None,
            accept_language: None,
            accepted_gaps: Vec::new(),
            private_addresses: PrivateAddresses::Block,
            resolver: None,
            pins: HashMap::new(),
            direct_policy: None,
            limiter: None,
            body_budget: None,
            hint_memory: None,
            limits: Limits {
                max_redirects: 20,
                max_body: 20 * 1024 * 1024,
                connect_timeout: Duration::from_secs(30),
                timeout: Duration::from_secs(120),
                max_connections: 256,
                idle_timeout: Duration::from_secs(300),
                retries: 2,
            },
        }
    }

    /// The browser the session is, from the profiles twinr bundles. Needs [`os`](Self::os).
    #[must_use]
    pub const fn browser(mut self, browser: Browser) -> Self {
        self.browser = Some(browser);
        self
    }

    /// The operating system the browser runs on. Each version has only the systems it was captured
    /// on; [`Browser::versions_for`] lists them.
    #[must_use]
    pub const fn os(mut self, os: Os) -> Self {
        self.os = Some(os);
        self
    }

    /// The browser's major version, such as `159`; when not set, the newest bundled for the
    /// operating system.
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

    /// Sends every connection through a proxy, unless a request picks its own with
    /// [`RequestBuilder::proxy`](crate::RequestBuilder::proxy): `http://[user:password@]host:port`
    /// with `CONNECT`, or SOCKS5 as `socks5://` or `socks5h://[user:password@]host:port` (port 1080
    /// when left out). A URL twinr cannot use fails [`build`](Self::build).
    ///
    /// Over HTTP the user and password go out as `Proxy-Authorization: Basic` on every
    /// `CONNECT`, before the proxy asks for them; Chrome sends its first `CONNECT` without them
    /// and adds them after the proxy answers 407. Only the proxy sees the difference, never the
    /// origin. Over SOCKS5 they go out with the username and password method (RFC 1929), and
    /// each takes 1 to 255 bytes.
    ///
    /// `socks5h://` lets the proxy resolve the host, as Chrome's `socks5://` does, so the
    /// [`PrivateAddresses`] check covers only what local DNS answers, as through an HTTP proxy.
    /// `socks5://` resolves the host here and asks the proxy for an address that passed.
    #[must_use]
    pub fn proxy(mut self, url: impl AsRef<str>) -> Self {
        self.proxy = Proxy::parse(url.as_ref()).map(Some);
        self
    }

    /// The certificates trusted as roots; by default the Chrome Root Store twinr bundles, which
    /// Chrome verifies with on every OS.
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

    /// Whether the session may connect to hosts that are not public, such as `localhost`, a
    /// private network or a cloud metadata address; [`PrivateAddresses::Block`] by default.
    #[must_use]
    pub const fn private_addresses(mut self, private: PrivateAddresses) -> Self {
        self.private_addresses = private;
        self
    }

    /// Builds the session.
    ///
    /// # Errors
    ///
    /// [`Error::NoBrowser`] or [`Error::NoOs`] when the identity is not chosen,
    /// [`Error::NoProfile`] for a version twinr does not bundle on that operating system,
    /// [`Error::UserAgent`] for a user agent no persona sends, [`Error::Conflict`] for more than
    /// one of a persona, a browser and a user agent, [`Error::InvalidLocale`] or
    /// [`Error::Conflict`] when the locale settings contradict each other or the persona,
    /// [`Error::Tls`] when the ClientHello has a gap not accepted, [`Error::InvalidProxy`] for a
    /// proxy URL twinr cannot use.
    pub fn build(mut self) -> Result<Session, Error> {
        if self.direct_policy.is_some()
            && (matches!(self.proxy, Ok(Some(_)))
                || self.private_addresses != PrivateAddresses::Block)
        {
            return Err(Error::Conflict(
                "a direct policy requires direct public connections".into(),
            ));
        }
        WARMED.call_once(|| drop(thread::Builder::new().name("twinr-warm".into()).spawn(warm)));
        let persona = self.identity()?;
        let (locale, accept_language) = self.language(&persona)?;
        let localize =
            |slots: &[(String, Option<String>)]| localized(slots, accept_language.as_deref());
        let owned = |slots: &[(twinr_h2::FieldName, Option<String>)]| {
            let slots = slots.iter();
            let slots = slots.map(|(name, value)| (name.as_str().to_owned(), value.clone()));
            slots.collect::<Vec<_>>()
        };
        let template = localize(&owned(&persona.headers.navigation));
        let post_template = localize(&owned(&persona.headers.navigation_post));
        let http1 = localize(&persona.headers.http1);
        let http1_insecure = localize(&persona.headers.http1_insecure);
        let http1_post = localize(&persona.headers.http1_post);
        let http1_insecure_post = localize(&persona.headers.http1_insecure_post);
        let connector = connector(&persona.tls, &self.roots, &self.accepted_gaps)?;
        let limits = self.limits;
        let hints = self
            .hint_memory
            .as_ref()
            .map_or_else(AcceptCh::default, |memory| {
                AcceptCh::shared(memory, &persona.name)
            });
        Ok(Session {
            inner: Arc::new(Inner {
                persona,
                locale,
                template,
                post_template,
                http1,
                http1_insecure,
                http1_post,
                http1_insecure_post,
                connector,
                proxy: self.proxy?.map(Arc::new),
                names: Names {
                    resolver: self.resolver.unwrap_or_else(Resolver::process),
                    pins: self.pins,
                    private: self.private_addresses,
                },
                direct_policy: self.direct_policy,
                limits,
                body_budget: self.body_budget,
                limiter: self.limiter,
                pool: Pool::new(limits.max_connections, limits.idle_timeout),
                hints,
            }),
            jar: Arc::default(),
        })
    }

    fn identity(&mut self) -> Result<Persona, Error> {
        let chose_browser = self.browser.is_some() || self.os.is_some() || self.version.is_some();
        let chose_agent = self.agent.user_agent.is_some();
        let chosen = [self.persona.is_some(), chose_browser, chose_agent];
        if chosen.into_iter().filter(|chose| *chose).count() > 1 {
            let reason = "a session takes one of a persona, a browser and a user agent";
            return Err(Error::Conflict(reason.to_owned()));
        }
        if let Some(persona) = self.agent.persona()? {
            return Ok(persona);
        }
        match (self.persona.take(), self.browser, self.os) {
            (Some(persona), ..) => Ok(persona),
            (None, None, _) => Err(Error::NoBrowser),
            (None, Some(_), None) => Err(Error::NoOs),
            (None, Some(browser), Some(os)) => catalog::persona(browser, os, self.version),
        }
    }

    /// The session's locale and the `accept-language` it sends, if the persona sends one.
    fn language(&self, persona: &Persona) -> Result<(Locale, Option<String>), Error> {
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
        Ok((locale, accept_language))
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

mod agent;
mod limits;
mod shared;
#[cfg(test)]
mod tests;
mod tls;
