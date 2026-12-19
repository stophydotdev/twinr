use super::{Capturing, matches};
use crate::tests::profiles::{captured, golden_os};
use crate::{Browser, PrivateAddresses, Session};

#[tokio::test(flavor = "multi_thread")]
async fn a_session_from_a_captured_browsers_user_agent_sends_what_that_browser_sent() {
    let capturing = Capturing::start();
    for &browser in Browser::ALL {
        let major = browser.versions().max().unwrap();
        let golden = captured(browser, major.into());
        let captured_agent = golden.header("user-agent").unwrap();
        let agent = captured_agent.replace("HeadlessChrome/", "Chrome/");
        let session = session_of(&agent, golden.header("sec-ch-ua"), &capturing);
        let os = golden_os(browser);
        assert_eq!(session.persona().name, format!("{browser}-{major}-{os}"));
        let ours = capturing.capture(&session, Session::get).await;
        matches(&ours, &golden, session.persona(), capturing.port);
    }
}

/// A session from a browser's user agent and, where it sent one, its `sec-ch-ua`, which tells
/// Brave from the Chrome whose user agent it sends.
fn session_of(agent: &str, brands: Option<&str>, capturing: &Capturing) -> Session {
    let mut session = Session::builder().user_agent(agent);
    if let Some(brands) = brands {
        session = session.user_agent_hint("sec-ch-ua", brands);
    }
    session
        .roots(capturing.roots.clone())
        .private_addresses(PrivateAddresses::Allow)
        .build()
        .unwrap()
}
