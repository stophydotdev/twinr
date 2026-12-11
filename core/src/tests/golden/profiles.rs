use std::io::Write;

use twinr_capture::Capture;
use twinr_tls::TlsConnector;

use super::{Capturing, matches};
use crate::tests::os_captures::ours;
use crate::tests::profiles::{
    accepted_gaps, directory, golden, majors, profile, sendable, session,
};
use crate::{Browser, Session};

#[tokio::test(flavor = "multi_thread")]
async fn every_profile_sends_what_its_browser_sent_but_its_known_gaps() {
    let capturing = Capturing::start();
    for major in majors() {
        let accepted = accepted_gaps(major);
        let gaps = match TlsConnector::new(&profile(major).tls, &capturing.roots) {
            Ok(_) => Vec::new(),
            Err(twinr_tls::Error::Unsupported(gaps)) => gaps,
            Err(error) => panic!("chrome {major}: {error}"),
        };
        assert_eq!(
            gaps, accepted,
            "chrome {major}: the gaps stock BoringSSL leaves"
        );
        let ours = capturing
            .capture(&session(major, capturing.roots.clone()), Session::get)
            .await;
        writeln!(
            std::io::stdout().lock(),
            "chrome {major}: ja4={} akamai={}",
            ours.fingerprints.as_ref().unwrap().ja4,
            ours.fingerprints
                .as_ref()
                .unwrap()
                .akamai
                .as_deref()
                .unwrap_or("-"),
        )
        .unwrap();
        matches(&ours, &golden(major), capturing.port);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_os_we_captured_sends_what_its_browser_sent_there() {
    let capturing = Capturing::start();
    for (major, os) in ours() {
        let session = Session::builder()
            .browser(Browser::Chrome)
            .os(os)
            .version(major)
            .roots(capturing.roots.clone())
            .accept_tls_gaps(accepted_gaps(major.into()).to_vec())
            .build()
            .unwrap();
        let sent = capturing.capture(&session, Session::get).await;
        let path = directory().join(format!("{major}.{os}.capture.json"));
        let captured = Capture::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        matches(&sent, &sendable(major.into(), captured), capturing.port);
    }
}
