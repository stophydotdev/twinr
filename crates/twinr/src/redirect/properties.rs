//! Properties of following a redirect: leaving the origin never carries a credential or a
//! header marked sensitive, and staying keeps what the caller set.
//!
//! Header names are lowercase here, as every hop's are: `RequestBuilder::header`,
//! `override_header` and `SessionBuilder::sensitive_header` lowercase them, and `is_sensitive`
//! compares names exactly.

use bytes::Bytes;
use proptest::prelude::*;
use twinr_h2::Field;
use url::Url;

use super::policy::{RedirectPolicy, Redirects};
use super::{BODY_HEADERS, next};
use crate::navigation::Hop;

const CREDENTIALS: [&str; 3] = ["authorization", "cookie", "proxy-authorization"];
const MARKED: &str = "x-api-key";

fn origin() -> impl Strategy<Value = String> {
    let scheme = prop_oneof![Just("http"), Just("https")];
    let host = prop_oneof![
        Just("a.example"),
        Just("b.example"),
        Just("A.example"),
        Just("127.0.0.1")
    ];
    let port = prop_oneof![Just(""), Just(":443"), Just(":80"), Just(":8443")];
    (scheme, host, port).prop_map(|(scheme, host, port)| format!("{scheme}://{host}{port}"))
}

fn location() -> impl Strategy<Value = String> {
    let path = prop_oneof![Just("/next"), Just("/a/b?q=1"), Just("#frag")];
    prop_oneof![
        (origin(), path.clone()).prop_map(|(origin, path)| format!("{origin}{path}")),
        path.prop_map(str::to_owned),
        Just("//b.example/x".to_owned()),
        Just("other".to_owned()),
    ]
}

fn headers() -> impl Strategy<Value = Vec<Field>> {
    let names: Vec<&str> = CREDENTIALS
        .iter()
        .chain(BODY_HEADERS.iter())
        .chain(&[MARKED, "accept", "x-custom"])
        .copied()
        .collect();
    let field = proptest::sample::select(names).prop_map(|name| Field::new(name, "v"));
    proptest::collection::vec(field, 0..10)
}

fn is(field: &Field, name: &str) -> bool {
    field.name.eq_ignore_ascii_case(name.as_bytes())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn leaving_the_origin_drops_every_credential_and_staying_keeps_them(
        from in origin(),
        location in location(),
        status in prop_oneof![Just(301_u16), Just(302), Just(303), Just(307), Just(308)],
        method in prop_oneof![Just("GET"), Just("POST"), Just("PUT"), Just("HEAD")],
        headers in headers(),
        same_origin_only in any::<bool>(),
    ) {
        let hop = Hop {
            method: method.to_owned(),
            url: Url::parse(&format!("{from}/start")).unwrap(),
            headers: headers.clone(),
            body: Bytes::from_static(b"body"),
            upload: None,
        };
        let response = [Field::new("location", location)];
        let marked = [MARKED.to_owned()];
        let policy = if same_origin_only { RedirectPolicy::SameOrigin } else { RedirectPolicy::Follow };
        let redirects = Redirects { policy, sensitive: &marked };
        let Some(next_hop) = next(&hop, status, &response, &redirects).unwrap() else {
            prop_assert!(same_origin_only);
            return Ok(());
        };
        let left = next_hop.url.origin() != hop.url.origin();
        prop_assert!(!(left && same_origin_only));
        let carried = |name: &str| next_hop.headers.iter().filter(|field| is(field, name)).count();
        let sent = |name: &str| headers.iter().filter(|field| is(field, name)).count();
        for name in CREDENTIALS.iter().chain(&[MARKED]) {
            let expected = if left { 0 } else { sent(name) };
            prop_assert_eq!(carried(name), expected, "{} after {} to {}", name, from, next_hop.url);
        }
        let null = next_hop.headers.iter().filter(|field| is(field, "origin"));
        if left {
            prop_assert!(null.into_iter().all(|field| field.value == "null"));
        }
        prop_assert_eq!(carried("accept"), sent("accept"));
    }
}
