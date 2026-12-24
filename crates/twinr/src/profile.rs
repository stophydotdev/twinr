use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::error::Error;
use crate::persona::Persona;

impl Persona {
    /// Loads browser profile `profile`, such as `profiles/chrome/159.json`, with how its pages send
    /// requests from `page`, such as `profiles/chrome/155.page.json`, for operating system
    /// `os` from `os_values`, such as `profiles/chrome/os.json`. Each `{placeholder}` in the
    /// profile's header values takes the value `os_values` lists for `os`: `user_agent_platform`
    /// for the user agent's platform token, a header name for that header's whole value, which also
    /// replaces one the profile spells out, such as the brands in `sec-ch-ua`. A `null`
    /// value marks one no capture of the browser on `os` recorded, such as a high-entropy client
    /// hint; a header that needs it is left out of the persona rather than sent with a guess.
    /// `full_version`, such as `150.0.7871.187`, is the build captured on `os`: the
    /// `sec-ch-ua-full-version` and `sec-ch-ua-full-version-list` hints name it in place of the
    /// profile's. Without it they name the build the profile was captured from.
    ///
    /// # Errors
    ///
    /// [`Error::PersonaJson`] if either text is not JSON of its kind, [`Error::InvalidPersona`]
    /// if `os_values` lacks `os`, a placeholder has no value, or what results fails
    /// [`Persona::from_json`].
    pub(crate) fn from_profile(
        (profile, page): (&str, Option<&str>),
        os_values: &str,
        os: &str,
    ) -> Result<Self, Error> {
        let mut profile: Map<String, Value> =
            serde_json::from_str(profile).map_err(Error::PersonaJson)?;
        let systems: BTreeMap<String, BTreeMap<String, Option<String>>> =
            serde_json::from_str(os_values).map_err(Error::PersonaJson)?;
        let values = systems
            .get(os)
            .ok_or_else(|| Error::InvalidPersona(format!("no values for {os}")))?;
        let headers = profile.get_mut("headers").and_then(Value::as_object_mut);
        let templates = headers.into_iter().flat_map(|headers| headers.values_mut());
        for template in templates.filter_map(Value::as_array_mut) {
            fill(template, values)?;
        }
        if let Some(Some(full_version)) = values.get("full_version") {
            name_build(&mut profile, full_version);
        }
        let browser = profile
            .get("browser")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let version = profile
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let major = version.split('.').next().unwrap_or_default();
        let name = format!("{browser}-{major}-{os}");
        profile.insert("name".to_owned(), name.into());
        profile.insert("platform".to_owned(), os.into());
        if let Some(page) = page {
            let page: Value = serde_json::from_str(page).map_err(Error::PersonaJson)?;
            profile.insert("subresources".to_owned(), page);
        }
        Self::from_json(&Value::Object(profile).to_string())
    }
}

/// The full-version hints with `full_version` in place of the build the profile names in
/// `sec-ch-ua-full-version`.
fn name_build(profile: &mut Map<String, Value>, full_version: &str) {
    let hints = profile
        .get_mut("headers")
        .and_then(|headers| headers.get_mut("client_hints"));
    let Some(hints) = hints.and_then(Value::as_array_mut) else {
        return;
    };
    let named = |pair: &Value, name: &str| pair.get(0).and_then(Value::as_str) == Some(name);
    let captured = hints
        .iter()
        .find(|pair| named(pair, "sec-ch-ua-full-version"))
        .and_then(|pair| pair.get(1)?.as_str())
        .map(|quoted| quoted.trim_matches('"').to_owned());
    let Some(captured) = captured.filter(|captured| !captured.is_empty()) else {
        return;
    };
    let full = ["sec-ch-ua-full-version", "sec-ch-ua-full-version-list"];
    let pairs = hints
        .iter_mut()
        .filter(|pair| full.iter().any(|name| named(pair, name)));
    for value in pairs.filter_map(|pair| pair.get_mut(1)) {
        if let Value::String(text) = value {
            *text = text.replace(&format!("\"{captured}\""), &format!("\"{full_version}\""));
        }
    }
}

fn fill(template: &mut Vec<Value>, values: &BTreeMap<String, Option<String>>) -> Result<(), Error> {
    let pairs = std::mem::take(template).into_iter();
    let filled: Vec<Option<Value>> = pairs
        .map(|pair| filled_pair(pair, values))
        .collect::<Result<_, _>>()?;
    *template = filled.into_iter().flatten().collect();
    Ok(())
}

fn filled_pair(
    mut pair: Value,
    values: &BTreeMap<String, Option<String>>,
) -> Result<Option<Value>, Error> {
    let own = pair.get(0).and_then(Value::as_str);
    let own = own.and_then(|name| values.get(name)).cloned().flatten();
    if let Some(Value::String(text)) = pair.get_mut(1) {
        let own = own.filter(|_| !text.contains('{'));
        let Some(value) = own.map_or_else(|| filled(text, values), |own| Ok(Some(own)))? else {
            return Ok(None);
        };
        *text = value;
    }
    Ok(Some(pair))
}

pub(crate) fn filled(
    text: &str,
    values: &BTreeMap<String, Option<String>>,
) -> Result<Option<String>, Error> {
    let mut filled = text.to_owned();
    for (placeholder, value) in values {
        let placeholder = format!("{{{placeholder}}}");
        match value {
            Some(value) => filled = filled.replace(&placeholder, value),
            None if filled.contains(&placeholder) => return Ok(None),
            None => {}
        }
    }
    let unfilled = filled.find('{').and_then(|start| filled.get(start..));
    if unfilled.is_some_and(|rest| rest.contains('}')) {
        return Err(Error::InvalidPersona(format!(
            "no OS value for a placeholder in {text:?}"
        )));
    }
    Ok(Some(filled))
}

#[cfg(test)]
mod tests {
    use crate::tests::{CHROME_156, OS_VALUES};
    use crate::{Error, Persona};

    const TWO_SYSTEMS: &str = r#"{
        "linux": {"user_agent_platform": "X11; Linux x86_64", "sec-ch-ua-platform": "\"Linux\"",
            "sec-ch-ua-platform-version": "\"\"", "sec-ch-ua-arch": "\"x86\"", "sec-ch-ua-bitness": "\"64\""},
        "plan10": {"user_agent_platform": "Plan 10; x64", "sec-ch-ua-platform": "\"Plan 10\"",
            "sec-ch-ua-platform-version": "\"1.0\"", "sec-ch-ua-arch": null, "sec-ch-ua-bitness": "\"64\""}
    }"#;

    #[test]
    fn each_os_fills_the_profile_placeholders_with_its_own_values() {
        for (os, agent, platform, arch) in [
            ("linux", "(X11; Linux x86_64)", "\"Linux\"", Some("\"x86\"")),
            ("plan10", "(Plan 10; x64)", "\"Plan 10\"", None),
        ] {
            let chrome = Persona::from_profile((CHROME_156, None), TWO_SYSTEMS, os).unwrap();
            assert_eq!(chrome.name, format!("chrome-156-{os}"));
            assert!(
                chrome
                    .navigation_header("user-agent")
                    .unwrap()
                    .contains(agent)
            );
            assert_eq!(
                chrome.navigation_header("sec-ch-ua-platform"),
                Some(platform)
            );
            assert_eq!(chrome.client_hint(b"sec-ch-ua-arch"), arch);
            assert_eq!(chrome.client_hint(b"sec-ch-ua-bitness"), Some("\"64\""));
        }
        let unknown = Persona::from_profile((CHROME_156, None), OS_VALUES, "plan9");
        assert!(
            matches!(unknown, Err(Error::InvalidPersona(_))),
            "{unknown:?}"
        );
        let unfilled = CHROME_156.replacen("{sec-ch-ua-arch}", "{sec-ch-ua-cpu}", 1);
        let failed = Persona::from_profile((&unfilled, None), OS_VALUES, "linux");
        assert!(
            matches!(failed, Err(Error::InvalidPersona(_))),
            "{failed:?}"
        );
    }
}
