use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde_json::Value;

use super::{Browser, OS_VALUES, Os, PROFILES};
use crate::error::Error;
use crate::persona::Persona;
use crate::profile::filled;
pub(crate) use hints::Hints;

/// Why a user agent picked no bundled persona. Every bundled persona is a desktop browser, and
/// one is picked only by the exact user agent it sends.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Unmatched {
    /// The user agent names no browser twinr bundles, such as `curl`.
    #[error("it names no browser twinr bundles")]
    UnknownBrowser,
    /// A phone's or tablet's browser, by a `Mobile` token or the hints' `mobile`, that no bundled
    /// mobile persona sends.
    #[error("it is a mobile browser twinr bundles no persona for")]
    Mobile,
    /// A browser built on a bundled one that adds or renames its product token, such as Edge
    /// (`Edg`), Opera (`OPR`) or `HeadlessChrome`. twinr has no persona for it, and refuses rather
    /// than send the browser it is built on: its sites see another browser than the one that
    /// earned the cookies.
    #[error("{product} is built on {base}, which twinr would impersonate instead")]
    Derived {
        /// The product token that differs, such as `Edg`.
        product: String,
        /// The bundled browser it is built on.
        base: Browser,
    },
    /// The platform in the user agent is no operating system twinr has `base`'s values for, such
    /// as `ChromeOS`.
    #[error("its platform is no operating system twinr has {base} on")]
    UnknownOs {
        /// The browser the user agent names.
        base: Browser,
    },
    /// The persona of that browser, major version and operating system sends another user agent,
    /// such as a different build of a release from before Chrome froze its minor versions.
    #[error("persona {persona} sends {expected:?}")]
    Differs {
        /// The persona's name, such as `chrome-100-linux`.
        persona: String,
        /// The user agent it sends.
        expected: String,
    },
    /// The client hints contradict the user agent or the persona it picks, or do not parse.
    #[error("client hints: {0}")]
    Hints(String),
}

impl Unmatched {
    /// A stable name for the reason, such as `derived`, for the bindings' errors.
    #[must_use]
    pub const fn key(&self) -> &'static str {
        match self {
            Self::UnknownBrowser => "unknown-browser",
            Self::Mobile => "mobile",
            Self::Derived { .. } => "derived",
            Self::UnknownOs { .. } => "unknown-os",
            Self::Differs { .. } => "differs",
            Self::Hints(_) => "hints",
        }
    }
}

/// One user agent a bundled persona sends.
struct Known {
    agent: String,
    browser: Browser,
    os: Os,
    major: u16,
    product: String,
    platform: String,
}

impl Known {
    /// Whether its product token names its own browser, as `Chrome/` names Chrome and not Brave.
    fn named(&self) -> bool {
        self.product.eq_ignore_ascii_case(self.browser.key())
    }
}

/// The user agent of every bundled persona, read from the profiles' templates and OS values.
fn known() -> &'static [Known] {
    static KNOWN: OnceLock<Vec<Known>> = OnceLock::new();
    KNOWN.get_or_init(|| {
        let rows = OS_VALUES
            .iter()
            .filter_map(|&(browser, os, major, values)| {
                let (.., profile, _) = PROFILES
                    .iter()
                    .find(|(of, bundled, ..)| (*of, *bundled) == (browser, major))?;
                let (agent, product, platform) = sent(profile, values, os)?;
                Some(Known {
                    agent,
                    browser,
                    os,
                    major,
                    product,
                    platform,
                })
            });
        rows.collect()
    })
}

/// The user agent `profile` sends on `os`, the name of its product token, the one carrying the
/// profile's version, such as `Chrome`, and its platform, such as `X11; Linux x86_64`.
fn sent(profile: &str, os_values: &str, os: Os) -> Option<(String, String, String)> {
    let profile: Value = serde_json::from_str(profile).ok()?;
    let systems: BTreeMap<String, BTreeMap<String, Option<String>>> =
        serde_json::from_str(os_values).ok()?;
    let values = systems.get(os.key())?;
    let navigation = profile.get("headers")?.get("navigation")?.as_array()?;
    let named = |pair: &&Value| pair.get(0).and_then(Value::as_str) == Some("user-agent");
    let template = navigation.iter().find(named)?.get(1)?.as_str()?;
    let agent = filled(template, values).ok()??;
    let version = profile.get("version")?.as_str()?;
    let parsed = Parsed::new(&agent);
    let product = parsed.products.iter().find_map(|token| {
        let (name, given) = token.split_once('/')?;
        (given == version).then(|| name.to_owned())
    })?;
    let platform = parsed.platform()?.to_owned();
    Some((agent, product, platform))
}

/// A user agent split into its product tokens, such as `Chrome/159.0.0.0`, and its comments,
/// the text in each pair of parentheses.
struct Parsed<'a> {
    products: Vec<&'a str>,
    comments: Vec<&'a str>,
}

impl<'a> Parsed<'a> {
    fn new(mut agent: &'a str) -> Self {
        let (mut products, mut comments) = (Vec::new(), Vec::new());
        while let Some(open) = agent.find('(') {
            let (before, inside) = agent.split_at(open);
            products.extend(before.split_whitespace());
            let inside = inside.get(1..).unwrap_or_default();
            let (comment, after) = inside.split_once(')').unwrap_or((inside, ""));
            comments.push(comment);
            agent = after;
        }
        products.extend(agent.split_whitespace());
        Self { products, comments }
    }

    fn platform(&self) -> Option<&'a str> {
        self.comments.first().copied()
    }

    fn names(&self) -> impl Iterator<Item = &'a str> + '_ {
        let names = self.products.iter();
        names.map(|token| token.split_once('/').map_or(*token, |(name, _)| name))
    }

    fn version(&self, product: &str) -> Option<&'a str> {
        let mut tokens = self.products.iter();
        tokens.find_map(|token| token.strip_prefix(product)?.strip_prefix('/'))
    }

    fn mobile(&self) -> bool {
        let segments = self.comments.iter().flat_map(|comment| comment.split(';'));
        self.names().any(|name| name == "Mobile") || segments.map(str::trim).any(|s| s == "Mobile")
    }
}

/// The bundled persona that sends exactly `agent`, checked against every set of `hints`.
///
/// Brave sends Chrome's user agent, so a user agent can name several personas: the one whose
/// product token it carries, Chrome, unless `hints` name brands, which then pick the other when
/// its brands are among them.
pub(crate) fn persona(agent: &str, hints: &[Hints]) -> Result<Persona, Error> {
    let parsed = Parsed::new(agent);
    let known = known();
    let mobile = parsed.mobile() || hints.iter().any(Hints::mobile);
    let sent = |k: &&Known| k.agent == agent && Parsed::new(&k.agent).mobile() == mobile;
    let mut found: Vec<&Known> = known.iter().filter(sent).collect();
    if found.is_empty() && mobile {
        return Err(Error::UserAgent(Unmatched::Mobile));
    }
    let branded = hints.iter().any(Hints::names_brands);
    found.sort_by_key(|k| k.named() == branded);
    let mut refused = None;
    for each in found {
        let persona = super::persona(each.browser, each.os, Some(each.major))?;
        match hints
            .iter()
            .try_for_each(|hint| hint.check(&persona, each.major))
        {
            Ok(()) => return Ok(persona),
            Err(error) => refused = Some(error),
        }
    }
    Err(refused.unwrap_or_else(|| unmatched(&parsed, known)))
}

/// Why `parsed` matched no persona: [`Error::NoProfile`] for a browser and operating system
/// twinr bundles at another major, [`Error::UserAgent`] otherwise.
fn unmatched(parsed: &Parsed<'_>, known: &[Known]) -> Error {
    let carried = |k: &&Known| parsed.version(&k.product).is_some();
    let base = known.iter().filter(carried).find(|k| k.named());
    let Some(base) = base.or_else(|| known.iter().find(carried)) else {
        return Error::UserAgent(renamed(parsed, known));
    };
    let browser = base.browser;
    let of_browser = || known.iter().filter(move |k| k.browser == browser);
    let template = |name: &str| {
        let mut agents = of_browser().map(|k| Parsed::new(&k.agent));
        agents.any(|agent| agent.names().any(|ours| ours == name))
    };
    if let Some(product) = parsed.names().find(|name| !template(name)) {
        let product = product.to_owned();
        return Error::UserAgent(Unmatched::Derived {
            product,
            base: browser,
        });
    }
    let version = parsed.version(&base.product).unwrap_or_default();
    let Some(major) = version
        .split('.')
        .next()
        .and_then(|major| major.parse().ok())
    else {
        return Error::UserAgent(Unmatched::UnknownBrowser);
    };
    let platform = parsed.platform().unwrap_or_default();
    let on = |k: &&Known| {
        let rest = platform.strip_prefix(k.platform.as_str());
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(';'))
    };
    let Some(os) = of_browser().find(on).map(|k| k.os) else {
        return Error::UserAgent(Unmatched::UnknownOs { base: browser });
    };
    match of_browser().find(|k| (k.os, k.major) == (os, major)) {
        Some(k) => Error::UserAgent(Unmatched::Differs {
            persona: format!("{browser}-{major}-{os}"),
            expected: k.agent.clone(),
        }),
        None => super::persona(browser, os, Some(major))
            .err()
            .unwrap_or(Error::UserAgent(Unmatched::UnknownBrowser)),
    }
}

/// [`Unmatched::Derived`] when a product token of `parsed` holds a bundled browser's, such as
/// `HeadlessChrome`, else [`Unmatched::UnknownBrowser`].
fn renamed(parsed: &Parsed<'_>, known: &[Known]) -> Unmatched {
    let named = known.iter().filter(|k| k.named());
    let derived = named.chain(known).find_map(|k| {
        let product = parsed
            .names()
            .find(|name| name.contains(k.product.as_str()))?;
        Some((product.to_owned(), k.browser))
    });
    derived.map_or(Unmatched::UnknownBrowser, |(product, base)| {
        Unmatched::Derived { product, base }
    })
}

mod hints;
#[cfg(test)]
mod tests;
