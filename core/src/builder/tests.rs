use twinr_tls::{ExtensionType, Gap, Roots};

use super::SessionBuilder;
use crate::Error;
use crate::tests::{CHROMIUM_GAPS, chromium};

fn unsupported(result: Result<crate::Session, Error>) -> Vec<Gap> {
    match result {
        Err(Error::Tls(twinr_tls::Error::Unsupported(gaps))) => gaps,
        other => panic!("expected unsupported gaps, got {other:?}"),
    }
}

#[test]
fn chromium_runs_only_once_both_of_its_gaps_are_accepted() {
    let mut gaps = unsupported(SessionBuilder::new(chromium()).build());
    gaps.sort_by_key(|gap| format!("{gap:?}"));
    let mut expected = CHROMIUM_GAPS.to_vec();
    expected.sort_by_key(|gap| format!("{gap:?}"));
    assert_eq!(gaps, expected);

    let alps_only = SessionBuilder::new(chromium()).accept_tls_gaps([CHROMIUM_GAPS[0].clone()]);
    assert_eq!(
        unsupported(alps_only.build()),
        std::slice::from_ref(&CHROMIUM_GAPS[1])
    );

    let session = SessionBuilder::new(chromium())
        .accept_tls_gaps(CHROMIUM_GAPS)
        .build();
    assert!(session.is_ok(), "{session:?}");
}

#[test]
fn only_missing_extensions_can_be_accepted() {
    let mut persona = chromium();
    persona.tls.grease = false;
    let builder = SessionBuilder::new(persona)
        .accept_tls_gaps(CHROMIUM_GAPS)
        .accept_tls_gaps([Gap::Padding]);
    assert!(matches!(builder.build(), Err(Error::Conflict(_))));
    let extra = Gap::MissingExtension(ExtensionType(0x0001));
    let accepted = SessionBuilder::new(chromium())
        .accept_tls_gaps(CHROMIUM_GAPS)
        .accept_tls_gaps([extra]);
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
            matches!(
                builder.accept_tls_gaps(CHROMIUM_GAPS).build(),
                Err(Error::Conflict(_))
            ),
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
    let builder = SessionBuilder::new(chromium())
        .accept_tls_gaps(CHROMIUM_GAPS)
        .proxy("http://alice:hunter2@proxy.example:8000");
    let shown = format!("{builder:?}");
    assert!(!shown.contains("hunter2") && !shown.contains("alice"));
    let session = builder.build().unwrap();
    let debug = format!("{session:?}");
    assert!(!debug.contains("hunter2") && !debug.contains("alice"));
    assert!(debug.contains("proxy.example"), "{debug}");
}
