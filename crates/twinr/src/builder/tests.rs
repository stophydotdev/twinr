use std::sync::Arc;

use twinr_tls::{Extension, ExtensionType, Gap};

use super::SessionBuilder;
use crate::tests::chromium;
use crate::{Browser, Error, Os};

#[test]
fn a_missing_extension_runs_only_once_accepted() {
    assert!(SessionBuilder::new().persona(chromium()).build().is_ok());
    let mut persona = chromium();
    for extension in &mut persona.tls.extensions {
        if let Extension::CompressCertificate { algorithms } = extension {
            algorithms.clear();
        }
    }
    let gap = Gap::MissingExtension(ExtensionType(27));
    let refused = SessionBuilder::new().persona(persona.clone()).build();
    let Err(Error::Tls(twinr_tls::Error::Unsupported(gaps))) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(gaps, std::slice::from_ref(&gap));
    let accepted = SessionBuilder::new()
        .persona(persona)
        .accept_tls_gaps([gap])
        .build();
    assert!(accepted.is_ok(), "{accepted:?}");
    let unused = Gap::MissingExtension(ExtensionType(0x0001));
    assert!(
        SessionBuilder::new()
            .persona(chromium())
            .accept_tls_gaps([unused])
            .build()
            .is_ok()
    );
    let mut plain = chromium();
    plain.tls.grease = false;
    let padding = SessionBuilder::new()
        .persona(plain)
        .accept_tls_gaps([Gap::Padding])
        .build();
    assert!(matches!(padding, Err(Error::Conflict(_))), "{padding:?}");
}

#[test]
fn a_locale_updates_accept_language_and_contradictions_fail() {
    let base = || SessionBuilder::new().persona(chromium());
    let sent = |builder: SessionBuilder| {
        let shared = &builder.build().unwrap().inner.templates;
        let mut templates = [&shared.navigation, &shared.http1, &shared.http1_insecure].into_iter();
        let values = templates.by_ref().flatten().filter_map(|(name, value)| {
            let language = name.eq_ignore_ascii_case(b"accept-language");
            language.then(|| value.clone().unwrap())
        });
        let mut values: Vec<_> = values.collect();
        values.dedup();
        assert_eq!(values.len(), 1, "{values:?}");
        values.remove(0)
    };
    assert_eq!(sent(base()), "en-US,en;q=0.9");
    assert_eq!(sent(base().locale("de-DE")), "de-DE,de;q=0.9");
    let exact = base()
        .locale("de-DE")
        .accept_language("de-DE,de;q=0.9,en;q=0.8");
    assert_eq!(sent(exact), "de-DE,de;q=0.9,en;q=0.8");
    let chrome = SessionBuilder::new()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .locale("de-DE");
    assert_eq!(sent(chrome), "de-DE,de;q=0.9");
    for contradiction in [
        base().locale("de-DE").accept_language("en-US,en;q=0.9"),
        base().accept_language("de-DE,de;q=0.9"),
        base().locale("de-DE").accept_language("de-DE;q=0,de;q=0.9"),
    ] {
        assert!(matches!(contradiction.build(), Err(Error::Conflict(_))));
    }
    let invalid = base().locale("de_DE").build();
    assert!(
        matches!(invalid, Err(Error::InvalidLocale(_))),
        "{invalid:?}"
    );
}

#[test]
fn debug_output_never_shows_credentials() {
    let builder = SessionBuilder::new()
        .persona(chromium())
        .proxy("http://alice:hunter2@proxy.example:8000");
    let shown = format!("{builder:?}");
    let session = builder.build().unwrap();
    let request = session
        .get("https://user:hunter2@example.com/")
        .header("authorization", "Bearer s3cret")
        .header("proxy-authorization", "Basic c2VjcmV0");
    let shown = format!("{shown} {session:?} {request:?}");
    for secret in ["hunter2", "alice", "s3cret", "c2VjcmV0"] {
        assert!(!shown.contains(secret), "{shown}");
    }
    for visible in ["proxy.example", "credentials", "proxy-authorization"] {
        assert!(shown.contains(visible), "{shown}");
    }
}

#[test]
fn a_session_is_an_identity_someone_chose() {
    let chosen = SessionBuilder::new()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .version(159)
        .build()
        .unwrap();
    assert_eq!(chosen.persona().name, "chrome-159-linux");
    let unchosen = SessionBuilder::new().build();
    assert!(matches!(unchosen, Err(Error::NoBrowser)), "{unchosen:?}");
    let no_os = SessionBuilder::new().browser(Browser::Chrome).build();
    assert!(matches!(no_os, Err(Error::NoOs)), "{no_os:?}");
    let both = SessionBuilder::new()
        .persona(chromium())
        .browser(Browser::Chrome)
        .build();
    assert!(matches!(both, Err(Error::Conflict(_))), "{both:?}");
}

#[test]
fn live_sessions_share_one_persona_and_the_templates_of_their_accept_language() {
    let locale = |tag: &str| {
        let builder = SessionBuilder::new().persona(chromium()).locale(tag);
        builder.build().unwrap()
    };
    let (first, second, german) = (locale("en-US"), locale("en-US"), locale("de-DE"));
    let [first, second, german] = [&first, &second, &german].map(|session| &session.inner);
    assert!(Arc::ptr_eq(&first.templates, &second.templates));
    assert!(!Arc::ptr_eq(&first.templates, &german.templates));
    assert!(Arc::ptr_eq(&first.persona, &german.persona));
    let mut edited = chromium();
    edited.timezone = "Europe/Berlin".to_owned();
    let edited = SessionBuilder::new().persona(edited).build().unwrap();
    assert!(!Arc::ptr_eq(&first.persona, &edited.inner.persona));
    assert_eq!(edited.persona().timezone, "Europe/Berlin");
}

#[test]
fn live_sessions_with_the_same_spec_share_one_connector() {
    let chrome = || SessionBuilder::new().persona(chromium()).build().unwrap();
    let firefox = SessionBuilder::new()
        .browser(Browser::Firefox)
        .os(Os::Linux)
        .build()
        .unwrap();
    let (first, second) = (chrome(), chrome());
    assert!(Arc::ptr_eq(&first.inner.connector, &second.inner.connector));
    assert!(!Arc::ptr_eq(
        &first.inner.connector,
        &firefox.inner.connector
    ));
}
