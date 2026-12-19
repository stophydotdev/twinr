use crate::persona::Persona;
use crate::tests::chromium;
use crate::{Browser, Error, Os};

#[test]
fn the_chromium_persona_loads_and_round_trips() {
    let persona = chromium();
    assert_eq!(persona.name, "chrome-156-linux");
    let json = serde_json::to_string(&persona).unwrap();
    assert_eq!(Persona::from_json(&json).unwrap(), persona);
    let misspelled = json.replacen("\"timezone\"", "\"time_zone\"", 1);
    let failed = Persona::from_json(&misspelled);
    assert!(matches!(failed, Err(Error::PersonaJson(_))), "{failed:?}");
}

#[test]
fn contradictory_personas_fail_to_load() {
    let json = serde_json::to_string(&chromium()).unwrap();
    for (slot, edited) in [
        ("\"locale\":\"en-US\"", "\"locale\":\"de-DE\""),
        ("[\"origin\",null]", "[\"cookie\",null]"),
        (
            "\"accept-language\",\"en-US",
            "\"accept-language\",\"en-US;q=0",
        ),
        ("[\"sec-ch-ua-arch\",null]", "[\"sec-ch-ua-arch\",\"x86\"]"),
        ("[\"cookie\",null]", "[\"cookie\",\"a=1\"]"),
        ("[\"origin\",null]", "[\"authorization\",\"Basic eA==\"]"),
        (
            "[\"origin\",null]",
            "[\"proxy-authorization\",\"Basic eA==\"]",
        ),
    ] {
        let persona = json.replacen(slot, edited, 1);
        assert_ne!(persona, json);
        let failed = Persona::from_json(&persona);
        assert!(
            matches!(failed, Err(Error::InvalidPersona(_))),
            "{edited}: {failed:?}"
        );
    }
}

type Edit = (&'static str, fn(&mut Persona));

fn slot(name: &str, value: Option<&str>) -> (String, Option<String>) {
    (name.to_owned(), value.map(str::to_owned))
}

#[test]
fn contradictory_http1_templates_fail_to_load() {
    let chrome = crate::catalog::persona(Browser::Chrome, Os::Linux, Some(159)).unwrap();
    assert!(!chrome.headers.http1.is_empty() && !chrome.headers.http1_insecure.is_empty());
    let edits: [Edit; 6] = [
        ("lists host twice", |persona| {
            persona.headers.http1.push(slot("host", None));
        }),
        ("no Host slot", |persona| {
            persona
                .headers
                .http1_insecure
                .retain(|(name, _)| name != "Host");
        }),
        ("cannot send", |persona| {
            persona.headers.http1.push(slot("X-A", Some("1\r\nX-B: 2")));
        }),
        ("cannot send", |persona| {
            persona.headers.http1.push(slot("X A", None));
        }),
        ("sends cookie", |persona| {
            let mut slots = persona.headers.http1.iter_mut();
            *slots.find(|(name, _)| name == "Cookie").unwrap() = slot("Cookie", Some("a=1"));
        }),
        ("sec-ch-ua-arch has no null slot", |persona| {
            persona
                .headers
                .http1
                .retain(|(name, _)| name != "sec-ch-ua-arch");
        }),
    ];
    for (reason, edit) in edits {
        let mut persona = chrome.clone();
        edit(&mut persona);
        let json = serde_json::to_string(&persona).unwrap();
        let failed = Persona::from_json(&json);
        let refused = |why: &String| why.contains(reason);
        assert!(
            matches!(&failed, Err(Error::InvalidPersona(why)) if refused(why)),
            "{reason}: {failed:?}"
        );
    }
    let mut insecure = chrome;
    insecure
        .headers
        .http1_insecure
        .retain(|(name, _)| !name.starts_with("sec-ch-ua"));
    Persona::from_json(&serde_json::to_string(&insecure).unwrap()).unwrap();
}
