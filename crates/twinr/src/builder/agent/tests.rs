use crate::tests::chromium;
use crate::{Browser, Error, Os, Session, Unmatched};

const CHROME_159: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

#[test]
fn a_user_agent_builds_the_session_of_its_persona() {
    let session = Session::builder().user_agent(CHROME_159).build().unwrap();
    let chosen = Session::builder()
        .browser(Browser::Chrome)
        .os(Os::Linux)
        .version(159)
        .build()
        .unwrap();
    assert_eq!(session.persona(), chosen.persona());
    let hinted = Session::builder()
        .user_agent(CHROME_159)
        .user_agent_hint("Sec-CH-UA-Platform", "\"Linux\"")
        .user_agent_data(r#"{"brands":[{"brand":"Google Chrome","version":"159"},{"brand":"Chromium","version":"159"}],"mobile":false}"#)
        .build();
    assert_eq!(hinted.unwrap().persona(), chosen.persona());
}

#[test]
fn a_user_agent_with_another_identity_or_hints_without_one_conflict() {
    let conflicts = vec![
        Session::builder()
            .user_agent(CHROME_159)
            .browser(Browser::Chrome),
        Session::builder().user_agent(CHROME_159).os(Os::Linux),
        Session::builder().user_agent(CHROME_159).version(159),
        Session::builder()
            .user_agent(CHROME_159)
            .persona(chromium()),
        Session::builder().user_agent_hint("sec-ch-ua-mobile", "?0"),
        Session::builder().user_agent_data("{\"mobile\":false}"),
    ];
    for builder in conflicts {
        let built = builder.build();
        assert!(matches!(built, Err(Error::Conflict(_))), "{built:?}");
    }
    let unread = Session::builder()
        .user_agent(CHROME_159)
        .user_agent_hint("sec-ch-ua", "Chromium")
        .build();
    let Err(Error::UserAgent(Unmatched::Hints(why))) = unread else {
        panic!("{unread:?}");
    };
    assert!(why.contains("sec-ch-ua"), "{why}");
    let yandex = format!("{CHROME_159} YaBrowser/25.0.0.0");
    let refused = Session::builder().user_agent(yandex).build().unwrap_err();
    assert_eq!(
        refused.to_string(),
        "no persona for that user agent: YaBrowser is built on chrome, which twinr would impersonate instead"
    );
}
