use bytes::Bytes;
use twinr_h2::Field;
use url::Url;

use super::RedirectPolicy::{self, Follow, Manual, SameOrigin};
use super::Redirects;
use crate::error::Error;
use crate::navigation::Hop;
use crate::redirect::next;

fn hop() -> Hop {
    Hop {
        method: "GET".to_owned(),
        url: Url::parse("https://a.example/start").unwrap(),
        headers: [
            "authorization",
            "cookie",
            "proxy-authorization",
            "x-api-key",
            "x-trace",
        ]
        .map(|name| Field::new(name, "v"))
        .to_vec(),
        body: Bytes::new(),
        upload: None,
    }
}

fn sent(policy: RedirectPolicy, location: &str) -> Result<Option<Vec<String>>, Error> {
    let response = [Field::new("location", location.to_owned())];
    let marked = ["x-api-key".to_owned()];
    let redirects = Redirects {
        policy,
        sensitive: &marked,
    };
    let next = next(&hop(), 302, &response, &redirects)?;
    let names = |hop: Hop| -> Vec<String> {
        let names = hop.headers.iter();
        names
            .map(|field| String::from_utf8_lossy(&field.name).into_owned())
            .collect()
    };
    Ok(next.map(names))
}

#[test]
fn a_hop_to_another_origin_drops_credentials_and_marked_headers() {
    let every = [
        "authorization",
        "cookie",
        "proxy-authorization",
        "x-api-key",
        "x-trace",
    ];
    let same = sent(Follow, "/next").unwrap().unwrap();
    assert_eq!(same, every);
    let cross = sent(Follow, "https://b.example/").unwrap().unwrap();
    assert_eq!(cross, ["x-trace"]);
    let other_port = sent(Follow, "https://a.example:8443/").unwrap().unwrap();
    assert_eq!(other_port, ["x-trace"]);
}

#[test]
fn policies_follow_all_same_origin_or_no_redirects() {
    assert!(sent(SameOrigin, "/next").unwrap().is_some());
    assert!(sent(SameOrigin, "https://b.example/").unwrap().is_none());
    assert!(sent(Manual, "/next").unwrap().is_none());
    assert!(sent(Manual, "http://[").unwrap().is_none());
    for policy in [Follow, SameOrigin] {
        let unparsed = sent(policy, "http://[");
        assert!(
            matches!(unparsed, Err(Error::InvalidUrl(_))),
            "{unparsed:?}"
        );
    }
    assert_eq!(RedirectPolicy::default(), Follow);
}
