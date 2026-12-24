//! Real Safari's link navigation and form submission, both captured with a cookie, replayed
//! through a [`Tab`](crate::Tab) of twinr's Safari persona and compared byte for byte: header
//! order, values and HPACK.

use std::fs;

use twinr_capture::Capture;

use super::{Capturing, matches};
use crate::tests::profiles::{directory, profile};
use crate::{Browser, Cookie, Priority, PrivateAddresses, Session};

fn golden(kind: &str) -> Capture {
    let path = directory(Browser::Safari).join(format!("27.{kind}.capture.json"));
    Capture::from_json(&fs::read_to_string(path).unwrap()).unwrap()
}

fn session(capturing: &Capturing) -> Session {
    let session = Session::builder()
        .persona(profile(Browser::Safari, 27))
        .roots(capturing.roots.clone())
        .private_addresses(PrivateAddresses::Allow)
        .build()
        .unwrap();
    let cookie = Cookie {
        name: "sid".to_owned(),
        value: "1".to_owned(),
        domain: "localhost".to_owned(),
        path: "/".to_owned(),
        expires: -1.0,
        http_only: false,
        secure: false,
        same_site: None,
        priority: Priority::Medium,
        partition_key: None,
    };
    session.import_cookies([cookie]).unwrap();
    session
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tabs_link_click_and_form_post_match_real_safari() {
    let capturing = Capturing::start();
    let link = golden("link");
    let followed = capturing
        .tab_capture(&session(&capturing), "", |tab| Box::pin(tab.follow("link")))
        .await;
    matches(
        &followed,
        &link,
        session(&capturing).persona(),
        capturing.port,
    );

    let form = golden("form");
    let submitted = capturing
        .tab_capture(&session(&capturing), "link", |tab| {
            Box::pin(tab.submit("submit", &[("q", "1")]))
        })
        .await;
    matches(
        &submitted,
        &form,
        session(&capturing).persona(),
        capturing.port,
    );
}
