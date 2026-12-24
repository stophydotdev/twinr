use std::collections::BTreeMap;

use super::Headers;
use crate::Error;
use crate::http2::HeaderBlock;

const CLIENT_HINTS: &str = "sec-ch-ua";
const LOW_ENTROPY_HINTS: [&str; 3] = ["sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"];
pub(super) const USER_AGENT_PLATFORM: &str = "user_agent_platform";

pub(super) fn is_client_hint(name: &str) -> bool {
    name.starts_with(CLIENT_HINTS)
}

pub(super) fn is_high_entropy_hint(name: &str) -> bool {
    name.starts_with(CLIENT_HINTS) && !LOW_ENTROPY_HINTS.contains(&name)
}

pub(super) fn hints(block: &HeaderBlock) -> Vec<(String, String)> {
    let hints = block
        .fields
        .iter()
        .filter(|field| field.name.starts_with(CLIENT_HINTS));
    hints
        .map(|field| (field.name.clone(), field.value.clone()))
        .collect()
}

pub(super) fn templates(
    golden: &HeaderBlock,
    hints: Vec<(String, String)>,
    base: &Headers,
) -> Result<Headers, Error> {
    let mut fields = Vec::new();
    for field in golden
        .fields
        .iter()
        .filter(|field| !field.name.starts_with(':'))
    {
        fields.push((field.name.clone(), Some(headed(&field.name, &field.value)?)));
    }
    let is_hint = |name: &String| name.starts_with(CLIENT_HINTS);
    let start = fields
        .iter()
        .position(|(name, _)| is_hint(name))
        .unwrap_or(fields.len());
    let run = fields
        .iter()
        .skip(start)
        .take_while(|(name, _)| is_hint(name))
        .count();
    let tail = fields.split_off(start + run);
    let golden_hints = fields.split_off(start);
    let low_entropy = hints.iter().filter(|(name, _)| !is_high_entropy_hint(name));
    let one_run = low_entropy
        .map(|(name, _)| name)
        .eq(golden_hints.iter().map(|(name, _)| name));
    if !one_run || tail.iter().any(|(name, _)| is_hint(name)) {
        return Err(Error::Profile(
            "the navigation's client hints are not one run the hinted navigation extends"
                .to_owned(),
        ));
    }
    let mut navigation = fields;
    for (name, _) in &hints {
        let sent = golden_hints.iter().find(|(hint, _)| hint == name);
        navigation.push(sent.cloned().unwrap_or_else(|| (name.clone(), None)));
    }
    navigation.extend(tail);
    for (index, (name, value)) in base.navigation.iter().enumerate() {
        if value.is_some() || is_hint(name) || navigation.iter().any(|(placed, _)| placed == name) {
            continue;
        }
        let mut earlier = base.navigation.iter().take(index).rev();
        let after = earlier
            .find_map(|(earlier, _)| navigation.iter().position(|(placed, _)| placed == earlier));
        navigation.insert(
            after.map_or(0, |position| position + 1),
            (name.clone(), None),
        );
    }
    let client_hints = hints
        .into_iter()
        .filter(|(name, _)| is_high_entropy_hint(name))
        .collect();
    Ok(Headers {
        navigation,
        client_hints,
        post: base.post.clone(),
        navigation_post: base.navigation_post.clone(),
        http1: Vec::new(),
        http1_insecure: Vec::new(),
        http1_post: Vec::new(),
        http1_insecure_post: Vec::new(),
        websocket: base.websocket.clone(),
        websocket_h2: base.websocket_h2.clone(),
    })
}

pub(super) fn derived_hints(
    golden: &HeaderBlock,
    base: &Headers,
    build: &str,
) -> Vec<(String, String)> {
    let sent = hints(golden);
    let full = build.rsplit(' ').next().unwrap_or_default();
    let major = full.split('.').next().unwrap_or_default();
    let brands = sent
        .iter()
        .find(|(name, _)| name == CLIENT_HINTS)
        .map_or_else(String::new, |(_, brands)| brands.clone());
    let full_list = brands.split(", ").map(|brand| {
        let (name, version) = brand.split_once(";v=").unwrap_or((brand, "\"\""));
        let version = version.trim_matches('"');
        let version = if version == major {
            full.to_owned()
        } else {
            format!("{version}.0.0.0")
        };
        format!("{name};v=\"{version}\"")
    });
    let full_list = full_list.collect::<Vec<_>>().join(", ");
    let slots = base
        .navigation
        .iter()
        .filter(|(name, _)| name.starts_with(CLIENT_HINTS));
    let value = |name: &str| -> Option<String> {
        if let Some((_, value)) = sent.iter().find(|(hint, _)| hint == name) {
            return Some(value.clone());
        }
        match name {
            "sec-ch-ua-full-version" => Some(format!("\"{full}\"")),
            "sec-ch-ua-full-version-list" => Some(full_list.clone()),
            _ => base
                .client_hints
                .iter()
                .find(|(hint, _)| hint == name)
                .map(|(_, value)| value.clone()),
        }
    };
    slots
        .filter_map(|(name, _)| Some((name.clone(), value(name)?)))
        .collect()
}

pub(super) fn placeholders(
    headers: &mut Headers,
    values: &BTreeMap<String, String>,
    notes: &mut Vec<String>,
) {
    let templates = [
        &mut headers.navigation,
        &mut headers.navigation_post,
        &mut headers.http1,
        &mut headers.http1_insecure,
        &mut headers.http1_post,
        &mut headers.http1_insecure_post,
    ];
    let fields = templates
        .into_iter()
        .flatten()
        .filter_map(|(name, value)| Some((&*name, value.as_mut()?)));
    let hints = headers
        .client_hints
        .iter_mut()
        .map(|(name, value)| (&*name, value));
    for (name, value) in fields.chain(hints) {
        let name = &name.to_ascii_lowercase();
        if name == "user-agent"
            && let Some(platform) = values.get(USER_AGENT_PLATFORM)
        {
            *value = value.replace(platform.as_str(), &format!("{{{USER_AGENT_PLATFORM}}}"));
        }
        let Some(placed) = values.get(name) else {
            continue;
        };
        let placeholder = format!("{{{name}}}");
        if value != placed && *value != placeholder {
            notes.push(format!(
                "{name}: captured {value}, the profile sends {placed} from the OS values"
            ));
        }
        *value = placeholder;
    }
}

/// `value` as a headed browser sends header `name`, given in any case.
pub(super) fn headed(name: &str, value: &str) -> Result<String, Error> {
    let name = name.to_ascii_lowercase();
    if name == "user-agent" {
        return Ok(value.replace("HeadlessChrome/", "Chrome/"));
    }
    if name.starts_with(CLIENT_HINTS) && value.contains("Headless") {
        return Err(Error::Profile(format!("{name} names a headless brand")));
    }
    Ok(value.to_owned())
}
