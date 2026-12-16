//! Real Safari's link navigation and form submission, both captured with a cookie, replayed
//! through twinr's Safari persona and compared byte for byte: header order, values and HPACK.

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
    };
    session.import_cookies([cookie]).unwrap();
    session
}

#[tokio::test(flavor = "multi_thread")]
async fn safaris_link_navigation_and_form_post_match_real_safari() {
    let capturing = Capturing::start();
    let link = golden("link");
    let followed = capturing
        .capture(&session(&capturing), |session, url| {
            session
                .get(&format!("{url}link"))
                .header("referer", url.to_owned())
        })
        .await;
    matches(
        &followed,
        &link,
        session(&capturing).persona(),
        capturing.port,
    );

    let form = golden("form");
    let submitted = capturing
        .capture(&session(&capturing), |session, url| {
            let request = session.request("POST", &format!("{url}submit"));
            let request = request.header("referer", format!("{url}link"));
            let request = request.header("content-type", "application/x-www-form-urlencoded");
            request.body("q=1")
        })
        .await;
    matches(
        &submitted,
        &form,
        session(&capturing).persona(),
        capturing.port,
    );
}
