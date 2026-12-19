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
        let session = Session::builder()
            .user_agent(agent)
            .roots(capturing.roots.clone())
            .private_addresses(PrivateAddresses::Allow)
            .build()
            .unwrap();
        let os = golden_os(browser);
        assert_eq!(session.persona().name, format!("{browser}-{major}-{os}"));
        let ours = capturing.capture(&session, Session::get).await;
        matches(&ours, &golden, session.persona(), capturing.port);
    }
}
