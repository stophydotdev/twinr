use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use twinr_tls::{Gap, Roots};

use crate::address::PrivateAddresses;
use crate::budget::BodyBudget;
use crate::cache::Cache;
use crate::catalog::{self, Browser, Os};
use crate::cors::Leaves;
use crate::error::Error;
use crate::hints::{AcceptCh, HintMemory};
use crate::limiter::Limiter;
use crate::locale::Locale;
use crate::network::Hooks;
use crate::persona::Persona;
use crate::pool::Pool;
use crate::proxy::Proxy;
use crate::redirect::RedirectPolicy;
use crate::resolver::{Names, Pinned, Resolver};
use crate::session::{Inner, Proxies, Session, TicketCache};
use crate::settings::Settings;
use agent::Agent;
pub(crate) use limits::Limits;
pub(crate) use templates::Templates;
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
    settings: Settings,
    accept_language: Option<String>,
    accepted_gaps: Vec<Gap>,
    private_addresses: PrivateAddresses,
    name_to_proxy: bool,
    resolver: Option<Resolver>,
    pins: HashMap<String, Pinned>,
    direct_policy: Option<crate::address::DirectPolicy>,
    limits: Limits,
    body_budget: Option<BodyBudget>,
    limiter: Option<Limiter>,
    cache: Option<usize>,
    hint_memory: Option<HintMemory>,
    redirects: RedirectPolicy,
    sensitive_headers: Vec<String>,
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
            settings: Settings::default(),
            accept_language: None,
            accepted_gaps: Vec::new(),
            private_addresses: PrivateAddresses::Block,
            name_to_proxy: false,
            resolver: None,
            pins: HashMap::new(),
            direct_policy: None,
            limiter: None,
            body_budget: None,
            cache: None,
            hint_memory: None,
            redirects: RedirectPolicy::Follow,
            sensitive_headers: Vec::new(),
            limits: Limits {
                max_redirects: 20,
                max_body: 20 * 1024 * 1024,
                connect_timeout: Duration::from_secs(30),
                timeout: Duration::from_secs(120),
                max_connections: 256,
                idle_timeout: Duration::from_secs(300),
                body_idle_timeout: Duration::from_secs(30),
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
    /// with `CONNECT`, `https://` for the same inside TLS to the proxy (port 443 when left out), or SOCKS5 as `socks5://` or `socks5h://[user:password@]host:port` (port 1080
    /// when left out). A URL twinr cannot use fails [`build`](Self::build).
    ///
    /// Over HTTP the user and password go out as `Proxy-Authorization: Basic` on every
    /// `CONNECT`, before the proxy asks for them, in the clear to an `http://` proxy; Chrome sends its first `CONNECT` without them
    /// and adds them after the proxy answers 407. Only the proxy sees the difference, never the
    /// origin. Over SOCKS5 they go out with the username and password method (RFC 1929), and
    /// each takes 1 to 255 bytes.
    ///
    /// An `https://` proxy's certificate is always checked, against [`roots`](Self::roots), and a
    /// bad one fails with [`Error::ProxyTls`]. The connection to it is the persona's own: the
    /// ClientHello it sends a site, and when the proxy picks HTTP/2, one connection that carries
    /// every tunnel.
    ///
    /// By default every host is resolved here, whatever the proxy, and the proxy gets an address that
    /// passed the [`PrivateAddresses`] check. So this machine's DNS server sees the host, and the
    /// address suits this machine's location rather than the proxy's. With
    /// [`PrivateAddresses::Allow`] an `http://`, `https://` or `socks5h://` proxy gets the name and nothing is
    /// looked up here, but a URL or a redirect can then reach the proxy's own network.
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
        self.settings.locale = Some(tag.into());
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

    /// Whether an `http://`, `https://` or `socks5h://` proxy gets a host's name once its addresses
    /// passed the [`PrivateAddresses`] check here, for a proxy that turns addresses down; off by
    /// default. The proxy looks the name up again, so a hostile name can lead it to a private
    /// address on its own network, never on this machine's. A pinned host still goes as its address.
    #[must_use]
    pub const fn name_to_proxy(mut self, names: bool) -> Self {
        self.name_to_proxy = names;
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
        warm::in_background();
        let identity = self.identity()?;
        let (locale, accept_language) = self.language(&identity)?;
        let templates = templates::shared(identity, accept_language);
        let persona = Arc::clone(&templates.persona);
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
                templates,
                connector,
                proxy: self.proxy?.map(Arc::new),
                names: Names {
                    resolver: self.resolver.unwrap_or_else(Resolver::process),
                    pins: self.pins,
                    private: self.private_addresses,
                    name_to_proxy: self.name_to_proxy,
                },
                direct_policy: self.direct_policy,
                limits,
                body_budget: self.body_budget,
                limiter: self
                    .limiter
                    .map(|limiter| (limiter, self.settings.lane.unwrap_or_default())),
                pool: Pool::new(limits.max_connections, limits.idle_timeout),
                leaves: Leaves::default(),
                tickets: TicketCache::default(),
                proxies: Proxies::default(),
                hints,
                redirects: self.redirects,
                sensitive_headers: self.sensitive_headers,
            }),
            jar: Arc::default(),
            cache: self.cache.map(Cache::new),
            hooks: Hooks::default(),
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
        let locale = match &self.settings.locale {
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

mod agent;
mod limits;
mod redirects;
mod shared;
mod templates;
#[cfg(test)]
mod tests;
mod tls;
pub(crate) mod warm;
