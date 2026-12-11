use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::error::Error;
use crate::persona::Persona;

impl Persona {
    /// Loads browser profile `profile`, such as `profiles/chrome/159.json`, for operating system
    /// `os` from `os_values`, such as `profiles/chrome/os.json`. Each `{placeholder}` in the
    /// profile's header values takes the value `os_values` lists for `os`: `user_agent_platform`
    /// for the user agent's platform token, a header name for that header's whole value. A `null`
    /// value marks one no capture of the browser on `os` recorded, such as a high-entropy client
    /// hint; a header that needs it is left out of the persona rather than sent with a guess.
    ///
    /// # Errors
    ///
    /// [`Error::PersonaJson`] if either text is not JSON of its kind, [`Error::InvalidPersona`]
    /// if `os_values` lacks `os`, a placeholder has no value, or what results fails
    /// [`Persona::from_json`].
    pub(crate) fn from_profile(profile: &str, os_values: &str, os: &str) -> Result<Self, Error> {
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
        Self::from_json(&Value::Object(profile).to_string())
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
    if let Some(Value::String(text)) = pair.get_mut(1) {
        let Some(value) = filled(text, values)? else {
            return Ok(None);
        };
        *text = value;
    }
    Ok(Some(pair))
}

fn filled(text: &str, values: &BTreeMap<String, Option<String>>) -> Result<Option<String>, Error> {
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
            let chrome = Persona::from_profile(CHROME_156, TWO_SYSTEMS, os).unwrap();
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
        let unknown = Persona::from_profile(CHROME_156, OS_VALUES, "plan9");
        assert!(
            matches!(unknown, Err(Error::InvalidPersona(_))),
            "{unknown:?}"
        );
        let unfilled = CHROME_156.replacen("{sec-ch-ua-arch}", "{sec-ch-ua-cpu}", 1);
        let failed = Persona::from_profile(&unfilled, OS_VALUES, "linux");
        assert!(
            matches!(failed, Err(Error::InvalidPersona(_))),
            "{failed:?}"
        );
    }
}
