use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::headers::USER_AGENT_PLATFORM;
use super::{Profile, navigations, profile};
use crate::http2::HeaderBlock;
use crate::{Capture, Error};

const FULL_VERSION: &str = "sec-ch-ua-full-version";

/// What one operating system puts in an existing browser profile, read from captures of the same
/// build running there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsProfile {
    /// `{"<os>": {placeholder: value}}`, the file `profiles/<browser>/<major>.<os>.json`.
    pub json: String,
    /// The index of the golden capture: the first navigation sent without being asked for
    /// client hints.
    pub golden: usize,
}

impl OsProfile {
    /// Reads the value of each placeholder in `profile` from `captures` of its build running on
    /// `os`: the user agent's platform token from the golden navigation, and each client hint from
    /// the navigation the browser repeated with high-entropy client hints, if it did. Then makes a profile
    /// from the captures with those values, as [`Profile::new`] would with `profile` as its base,
    /// and checks it is `profile` but for the build's name, so the browser differs on `os` only
    /// in those values. Another patch of the release than `profile`'s is named by `full_version`.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] if `profile` is not JSON, [`Error::Profile`] when the captures lack a value
    /// for a placeholder or make a profile that differs from `profile`, naming the parts that do.
    pub fn new(profile_json: &str, os: &str, captures: &[Capture]) -> Result<Self, Error> {
        let (golden, request, hinted) = navigations(captures)?;
        let hinted = hinted.unwrap_or(request);
        let after_platform = after_platform(profile_json)?;
        let value = |name: &String| {
            let value = captured(name, (request, hinted), &after_platform);
            let value = value.ok_or_else(|| profile(&format!("no captured value for {name}")));
            Ok::<_, Error>((name.clone(), value?.to_owned()))
        };
        let mut values: Vec<(String, String)> = placeholders(profile_json)
            .iter()
            .map(value)
            .collect::<Result<_, _>>()?;
        let by_os = BTreeMap::from([(os, values.iter().cloned().collect::<BTreeMap<_, _>>())]);
        let made = Profile::new(profile_json, &serde_json::to_string(&by_os)?, os, captures)?;
        let build = header(hinted, FULL_VERSION).map(|quoted| quoted.trim_matches('"').to_owned());
        let patch = full_version(profile_json)?.zip(build);
        let patch = patch.filter(|(own, there)| own != there);
        let made = match &patch {
            Some((own, there)) => made.json.replace(there, own),
            None => made.json,
        };
        values.extend(patch.map(|patch| ("full_version".to_owned(), patch.1)));
        let differences = differences(profile_json, &made)?;
        if !differences.is_empty() {
            let parts = differences.join(", ");
            return Err(profile(&format!("on {os} the build differs in {parts}")));
        }
        Ok(Self {
            json: values_json(os, &values)?,
            golden,
        })
    }
}

/// The build `profile_json` names in `sec-ch-ua-full-version`.
fn full_version(profile_json: &str) -> Result<Option<String>, Error> {
    let profile: Value = serde_json::from_str(profile_json)?;
    let hints = profile.pointer("/headers/client_hints");
    let mut hints = hints.and_then(Value::as_array).into_iter().flatten();
    let named = hints.find(|pair| pair.get(0).is_some_and(|name| name == FULL_VERSION));
    let value = named.and_then(|pair| pair.get(1)?.as_str());
    Ok(value.map(|quoted| quoted.trim_matches('"').to_owned()))
}

fn placeholders(profile_json: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for (start, _) in profile_json.match_indices('{') {
        let rest = profile_json.get(start + 1..).unwrap_or_default();
        let Some(name) = rest.split_once('}').map(|(name, _)| name) else {
            continue;
        };
        let is_name = !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-' || byte == b'_');
        if is_name && !names.iter().any(|known| known == name) {
            names.push(name.to_owned());
        }
    }
    names.sort_by_key(|name| name != USER_AGENT_PLATFORM);
    names
}

fn captured<'a>(
    name: &str,
    (request, hinted): (&'a HeaderBlock, &'a HeaderBlock),
    after_platform: &str,
) -> Option<&'a str> {
    if name == USER_AGENT_PLATFORM {
        let token = header(request, "user-agent").and_then(platform_token)?;
        return token.strip_suffix(after_platform);
    }
    header(hinted, name).or_else(|| header(request, name))
}

/// What the profile's user agent puts between the platform token and its closing parenthesis,
/// such as Firefox's `; rv:153.0`, which the captured token ends with too.
fn after_platform(profile_json: &str) -> Result<String, Error> {
    let placeholder = format!("{{{USER_AGENT_PLATFORM}}}");
    let after = profile_json
        .split_once(&placeholder)
        .map(|(_, after)| after);
    let after = after
        .and_then(|after| after.split_once(')'))
        .map(|(after, _)| after);
    after
        .map(str::to_owned)
        .ok_or_else(|| profile("the profile's user agent has no platform placeholder"))
}

fn header<'a>(block: &'a HeaderBlock, name: &str) -> Option<&'a str> {
    let field = block.fields.iter().find(|field| field.name == name);
    field.map(|field| field.value.as_str())
}

fn platform_token(agent: &str) -> Option<&str> {
    let (_, rest) = agent.split_once('(')?;
    rest.split_once(')').map(|(token, _)| token)
}

/// The parts of a profile that differ, apart from its build and its `subresources`, which no
/// navigation shows.
fn differences(expected: &str, made: &str) -> Result<Vec<String>, Error> {
    let parse = |text: &str| -> Result<BTreeMap<String, Value>, Error> {
        let mut parts: BTreeMap<String, Value> = serde_json::from_str(text)?;
        parts.remove("build");
        parts.remove("subresources");
        if let Some(Value::Object(headers)) = parts.remove("headers") {
            let named = headers
                .into_iter()
                .map(|(name, part)| (format!("headers.{name}"), part));
            parts.extend(named);
        }
        Ok(parts)
    };
    let (expected, made) = (parse(expected)?, parse(made)?);
    let names = expected.keys().chain(made.keys());
    let differing: BTreeSet<&String> = names
        .filter(|name| expected.get(*name) != made.get(*name))
        .collect();
    Ok(differing.into_iter().cloned().collect())
}

fn values_json(os: &str, values: &[(String, String)]) -> Result<String, Error> {
    let mut lines = Vec::new();
    for (name, value) in values {
        let (name, value) = (serde_json::to_string(name)?, serde_json::to_string(value)?);
        lines.push(format!("    {name}: {value}"));
    }
    let os = serde_json::to_string(os)?;
    Ok(format!("{{\n  {os}: {{\n{}\n  }}\n}}\n", lines.join(",\n")))
}

#[cfg(test)]
mod tests;
