use twinr_tls::{Extension, ExtensionType, Gap, Roots};

use super::SessionBuilder;
use crate::tests::chromium;
use crate::{Error, Persona};

fn unsupported(result: Result<crate::Session, Error>) -> Vec<Gap> {
    match result {
        Err(Error::Tls(twinr_tls::Error::Unsupported(gaps))) => gaps,
        other => panic!("expected unsupported gaps, got {other:?}"),
    }
}

#[test]
fn chromium_builds_with_no_gap_accepted() {
    let session = SessionBuilder::new(chromium()).build();
    assert!(session.is_ok(), "{session:?}");
}

/// Chromium with `record_size_limit`, which stock BoringSSL cannot send.
fn with_record_size_limit() -> Persona {
    let mut persona = chromium();
    persona
        .tls
        .extensions
        .push(Extension::RecordSizeLimit { limit: 0x4001 });
    persona
}

#[test]
fn a_missing_extension_runs_only_once_accepted() {
    let record_size_limit = Gap::MissingExtension(ExtensionType(28));
    assert_eq!(
        unsupported(SessionBuilder::new(with_record_size_limit()).build()),
        std::slice::from_ref(&record_size_limit)
    );
    let session = SessionBuilder::new(with_record_size_limit())
        .accept_tls_gaps([record_size_limit])
        .build();
    assert!(session.is_ok(), "{session:?}");
}

#[test]
fn only_missing_extensions_can_be_accepted() {
    let mut persona = chromium();
    persona.tls.grease = false;
    let builder = SessionBuilder::new(persona).accept_tls_gaps([Gap::Padding]);
    assert!(matches!(builder.build(), Err(Error::Conflict(_))));
    let extra = Gap::MissingExtension(ExtensionType(0x0001));
    let accepted = SessionBuilder::new(chromium()).accept_tls_gaps([extra]);
    assert!(accepted.build().is_ok());
}

fn accept_language(builder: &SessionBuilder) -> Result<String, Error> {
    let (_, template) = builder.template()?;
    let slot = template
        .iter()
        .find(|slot| slot.name == "accept-language")
        .unwrap();
    Ok(String::from_utf8(slot.value.clone().unwrap().to_vec()).unwrap())
}

#[test]
fn a_locale_updates_accept_language_and_contradictions_fail() {
    let base = || SessionBuilder::new(chromium()).roots(Roots::System);
    assert_eq!(accept_language(&base()).unwrap(), "en-US,en;q=0.9");
    assert_eq!(
        accept_language(&base().locale("de-DE")).unwrap(),
        "de-DE,de;q=0.9"
    );
    assert_eq!(
        accept_language(
            &base()
                .locale("de-DE")
                .accept_language("de-DE,de;q=0.9,en;q=0.8")
        )
        .unwrap(),
        "de-DE,de;q=0.9,en;q=0.8"
    );
    let contradictions = [
        base().locale("de-DE").accept_language("en-US,en;q=0.9"),
        base().accept_language("de-DE,de;q=0.9"),
        base().locale("de-DE").accept_language("de-DE;q=0,de;q=0.9"),
    ];
    for builder in contradictions {
        assert!(
            matches!(builder.build(), Err(Error::Conflict(_))),
            "contradiction accepted"
        );
    }
    assert!(matches!(
        base().locale("de_DE").build(),
        Err(Error::InvalidLocale(_))
    ));
}

#[test]
fn proxy_credentials_never_show_in_debug() {
    let builder = SessionBuilder::new(chromium()).proxy("http://alice:hunter2@proxy.example:8000");
    let shown = format!("{builder:?}");
    assert!(!shown.contains("hunter2") && !shown.contains("alice"));
    let session = builder.build().unwrap();
    let debug = format!("{session:?}");
    assert!(!debug.contains("hunter2") && !debug.contains("alice"));
    assert!(debug.contains("proxy.example"), "{debug}");
}
