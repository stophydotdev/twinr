use super::SessionBuilder;
use crate::catalog::{self, Hints};
use crate::error::Error;
use crate::persona::Persona;

/// A real browser's `User-Agent` and what it said besides: the `sec-ch-ua*` headers first, then
/// each `navigator.userAgentData` given.
#[derive(Debug)]
pub(crate) struct Agent {
    pub(crate) user_agent: Option<String>,
    pub(crate) hints: Result<Vec<Hints>, Error>,
}

impl Default for Agent {
    fn default() -> Self {
        Self {
            user_agent: None,
            hints: Ok(vec![Hints::default()]),
        }
    }
}

impl Agent {
    /// The persona that sends the user agent, or `None` when none was given.
    pub(crate) fn persona(&mut self) -> Result<Option<Persona>, Error> {
        let hints = std::mem::replace(&mut self.hints, Ok(Vec::new()))?;
        let hinted = hints.iter().any(|hints| *hints != Hints::default());
        match &self.user_agent {
            Some(agent) => catalog::from_user_agent(agent, &hints).map(Some),
            None if hinted => Err(Error::Conflict(
                "client hints check a user agent, and none was given".to_owned(),
            )),
            None => Ok(None),
        }
    }
}

impl SessionBuilder {
    /// The bundled persona that sends exactly `user_agent`, a real browser's `User-Agent`, in
    /// place of [`browser`](Self::browser), [`os`](Self::os) and [`version`](Self::version), so
    /// cookies such as `cf_clearance` that the browser earned, and a site binds to it, keep
    /// working. The browser, its major version and its operating system are read from the user
    /// agents the profiles send, so a newly captured release needs no code. Setting a browser or
    /// a persona too fails [`build`](Self::build) with [`Error::Conflict`].
    ///
    /// A user agent no persona sends fails with [`Error::NoProfile`] for a major twinr does not
    /// bundle on that operating system, and otherwise with [`Error::UserAgent`]: a mobile
    /// browser, one twinr does not bundle, a platform it has no values for, another build of a
    /// bundled major, or a browser built on a bundled one that names itself, such as Edge
    /// (`Edg/`), Opera (`OPR/`) or `HeadlessChrome`. twinr bundles no persona for those and
    /// refuses rather than send the browser they are built on, which a site that bound the
    /// cookies to Edge tells apart.
    #[must_use]
    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.agent.user_agent = Some(user_agent.into());
        self
    }

    /// What the browser's `navigator.userAgentData` reported, as JSON: its `toJSON()` or what
    /// `getHighEntropyValues` resolves to. Its `mobile`, `platform` and `brands` must agree with
    /// the persona [`user_agent`](Self::user_agent) picks: the same platform, and the brand
    /// the persona's `sec-ch-ua` names at its major, such as `Chromium`, at that major. Brands the
    /// persona does not send are not compared, such as `Google Chrome` on Linux, where the bundled
    /// Chrome brands itself `Chromium` alone. A contradiction fails [`build`](Self::build) with
    /// [`Error::UserAgent`].
    #[must_use]
    pub fn user_agent_data(mut self, json: impl AsRef<str>) -> Self {
        let data = Hints::from_user_agent_data(json.as_ref());
        self.agent.hints = self.agent.hints.and_then(|mut hints| {
            hints.push(data?);
            Ok(hints)
        });
        self
    }

    /// A `sec-ch-ua`, `sec-ch-ua-mobile` or `sec-ch-ua-platform` header the browser sent, checked
    /// as [`user_agent_data`](Self::user_agent_data) is; other names are ignored.
    #[must_use]
    pub fn user_agent_hint(mut self, name: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        let read = |mut hints: Vec<Hints>| {
            let headers = hints
                .first_mut()
                .map(|headers| headers.header(name.as_ref(), value.as_ref()));
            headers.transpose().map(|_| hints)
        };
        self.agent.hints = self.agent.hints.and_then(read);
        self
    }
}

#[cfg(test)]
mod tests;
