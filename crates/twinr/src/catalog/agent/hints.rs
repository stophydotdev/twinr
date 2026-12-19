use serde::Deserialize;

use super::Unmatched;
use crate::error::Error;
use crate::persona::Persona;

/// What a browser said about itself besides its user agent, as `sec-ch-ua*` headers or
/// `navigator.userAgentData`. A field left out says nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Hints {
    brands: Option<Vec<(String, String)>>,
    mobile: Option<bool>,
    platform: Option<String>,
}

#[derive(Deserialize)]
struct UserAgentData {
    brands: Option<Vec<Brand>>,
    mobile: Option<bool>,
    platform: Option<String>,
}

#[derive(Deserialize)]
struct Brand {
    brand: String,
    version: String,
}

impl Hints {
    /// Reads `navigator.userAgentData` as JSON: its `toJSON()` or what `getHighEntropyValues`
    /// resolves to. Fields besides `brands`, `mobile` and `platform` are ignored.
    pub(crate) fn from_user_agent_data(json: &str) -> Result<Self, Error> {
        let data: UserAgentData = serde_json::from_str(json).map_err(|error| {
            Error::UserAgent(Unmatched::Hints(format!("not userAgentData JSON: {error}")))
        })?;
        let brands = data.brands.map(|brands| {
            let pairs = brands.into_iter();
            pairs.map(|brand| (brand.brand, brand.version)).collect()
        });
        Ok(Self {
            brands,
            mobile: data.mobile,
            platform: data.platform,
        })
    }

    /// Reads one header the browser sent; names other than `sec-ch-ua`, `sec-ch-ua-mobile` and
    /// `sec-ch-ua-platform` say nothing about which persona it is.
    pub(crate) fn header(&mut self, name: &str, value: &str) -> Result<(), Error> {
        let unreadable = || {
            let reason = format!("{name}: {value:?} is not a structured header twinr reads");
            Error::UserAgent(Unmatched::Hints(reason))
        };
        match name.to_ascii_lowercase().as_str() {
            "sec-ch-ua" => self.brands = Some(brand_list(value).ok_or_else(unreadable)?),
            "sec-ch-ua-mobile" => self.mobile = Some(boolean(value).ok_or_else(unreadable)?),
            "sec-ch-ua-platform" => self.platform = Some(string(value).ok_or_else(unreadable)?),
            _ => {}
        }
        Ok(())
    }

    pub(crate) const fn names_brands(&self) -> bool {
        self.brands.is_some()
    }

    pub(crate) const fn mobile(&self) -> bool {
        matches!(self.mobile, Some(true))
    }

    /// Checks these hints against what `persona`, of major version `major`, sends: the same
    /// `sec-ch-ua-platform`, and the brand its `sec-ch-ua` names at `major`, at that major. Brands
    /// the persona does not send, such as `Google Chrome` beside `Chromium`, are not compared.
    pub(crate) fn check(&self, persona: &Persona, major: u16) -> Result<(), Error> {
        let contradiction = |reason: String| Err(Error::UserAgent(Unmatched::Hints(reason)));
        let persona_name = &persona.name;
        let sent_platform = persona.navigation_header("sec-ch-ua-platform");
        let sent_platform = sent_platform.and_then(|value| Some(quoted(value)?.0));
        if let Some(platform) = self
            .platform
            .as_ref()
            .filter(|_| self.platform != sent_platform)
        {
            let sent = sent_platform.unwrap_or_else(|| "none".to_owned());
            return contradiction(format!(
                "platform {platform:?}, where {persona_name} sends {sent}"
            ));
        }
        let Some(brands) = &self.brands else {
            return Ok(());
        };
        let sent = persona.navigation_header("sec-ch-ua").and_then(brand_list);
        let major = major.to_string();
        let at_major = |(_, version): &&(String, String)| version.split('.').next() == Some(&major);
        let ours: Vec<&(String, String)> = sent.iter().flatten().filter(at_major).collect();
        if ours.is_empty() {
            return contradiction(format!("brands, where {persona_name} sends no sec-ch-ua"));
        }
        let given = |brand: &str| {
            brands
                .iter()
                .filter(at_major)
                .any(|(given, _)| given == brand)
        };
        match ours.iter().find(|(brand, _)| !given(brand)) {
            Some((brand, _)) => contradiction(format!(
                "brands {brands:?} lack {brand} {major}, which {persona_name} sends"
            )),
            None => Ok(()),
        }
    }
}

/// A structured-header string and nothing after it.
fn string(value: &str) -> Option<String> {
    let (text, rest) = quoted(value.trim())?;
    rest.trim().is_empty().then_some(text)
}

/// A structured-header boolean: `?1` or `?0`.
fn boolean(value: &str) -> Option<bool> {
    match value.trim() {
        "?1" => Some(true),
        "?0" => Some(false),
        _ => None,
    }
}

/// The brands and versions of a `sec-ch-ua` value, a structured-header list of strings each with
/// a `v` parameter, such as `"Chromium";v="159", "Not/A)Brand";v="8"`.
fn brand_list(value: &str) -> Option<Vec<(String, String)>> {
    let mut brands = Vec::new();
    let mut rest = value.trim_start();
    while !rest.is_empty() {
        let (brand, after) = quoted(rest)?;
        let (version, after) = parameters(after)?;
        brands.push((brand, version?));
        rest = after.trim_start();
        rest = match rest.strip_prefix(',') {
            Some(next) => next.trim_start(),
            None if rest.is_empty() => rest,
            None => return None,
        };
    }
    Some(brands)
}

/// The value of the `v` parameter among the `;key="value"` parameters that open `text`, and what
/// follows them.
fn parameters(mut text: &str) -> Option<(Option<String>, &str)> {
    let mut version = None;
    while let Some(after) = text.strip_prefix(';') {
        let (key, value) = after.trim_start().split_once('=')?;
        let (value, rest) = quoted(value)?;
        if key == "v" {
            version = Some(value);
        }
        text = rest;
    }
    Some((version, text))
}

/// The structured-header string that opens `text`, unescaped, and what follows it.
fn quoted(text: &str) -> Option<(String, &str)> {
    let mut chars = text.strip_prefix('"')?.char_indices();
    let mut value = String::new();
    while let Some((at, letter)) = chars.next() {
        match letter {
            '"' => return Some((value, text.get(at + 2..)?)),
            '\\' => value.push(chars.next()?.1),
            _ => value.push(letter),
        }
    }
    None
}
