use std::io::Write;

use twinr_tls::TlsConnector;

use super::{Capturing, matches};
use crate::Session;
use crate::tests::profiles::{PROFILES, golden, profile, session};

#[tokio::test(flavor = "multi_thread")]
async fn every_profile_sends_what_its_browser_sent_but_its_known_gaps() {
    let capturing = Capturing::start();
    for (major, accepted) in PROFILES {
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
