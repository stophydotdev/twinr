use super::super::server::{Quirk, Reply, Server};
use super::super::{PAGE, encoded, gzip};
use super::bounded;
use crate::{Error, Protocol};

const CODINGS: [(&str, &str); 6] = [
    ("gzip", "gzip"),
    ("x-gzip", "gzip"),
    ("deflate", "deflate"),
    ("deflate", "raw-deflate"),
    ("br", "br"),
    ("zstd", "zstd"),
];

/// A page in windows-1252, whose `é` is the single byte 0xE9 and is not UTF-8.
const LATIN: &[u8] = b"<html><meta charset=windows-1252><p>caf\xe9</p></html>";

async fn coded(quirk: Quirk) -> Server {
    Server::start_with(quirk, |seen| {
        let path = seen.path.trim_start_matches('/');
        if let Some((header, kind)) = CODINGS.iter().find(|(_, kind)| *kind == path) {
            return Reply::ok(encoded(kind)).with("content-encoding", *header);
        }
        match path {
            "stacked" => Reply::ok(gzip(&encoded("br"))).with("content-encoding", "br, gzip"),
            "truncated" => {
                let whole = gzip(&PAGE.repeat(64));
                Reply::ok(whole[..whole.len() / 2].to_vec()).with("content-encoding", "gzip")
            }
            "garbage-br" => Reply::ok(b"not brotli at all".to_vec()).with("content-encoding", "br"),
            "unknown" => Reply::ok(PAGE.to_vec()).with("content-encoding", "compress"),
            "latin" => {
                Reply::ok(LATIN.to_vec()).with("content-type", "text/html; charset=windows-1252")
            }
            _ => Reply::ok(PAGE.to_vec()),
        }
    })
    .await
}

/// Reads every coding from a server of `quirk` and checks the page and, from the first request,
/// the codings Chrome offered.
async fn decodes_each(quirk: Quirk) {
    let server = coded(quirk).await;
    let session = server.chrome().build().unwrap();
    for (_, kind) in CODINGS {
        let page = bounded(session.get(&server.url(&format!("/{kind}"))).send()).await;
        assert_eq!(page.unwrap().body.as_ref(), PAGE, "{kind}");
    }
    let sent = &server.seen()[0];
    assert_eq!(sent.header("accept-encoding"), "gzip, deflate, br, zstd");
}

#[tokio::test]
async fn every_coding_chrome_offers_decodes_over_h2_and_http1() {
    decodes_each(Quirk::None).await;
    decodes_each(Quirk::Http1).await;
}

#[tokio::test]
async fn codings_listed_in_order_are_undone_in_reverse() {
    let server = coded(Quirk::None).await;
    let page = bounded(server.session().get(&server.url("/stacked")).send()).await;
    assert_eq!(page.unwrap().body.as_ref(), PAGE);
}

#[tokio::test]
async fn a_broken_body_is_a_decode_error_and_an_unknown_coding_arrives_as_sent() {
    let server = coded(Quirk::None).await;
    let session = server.session();
    for path in ["/truncated", "/garbage-br"] {
        let broken = bounded(session.get(&server.url(path)).send()).await;
        assert!(
            matches!(broken, Err(Error::Decode { .. })),
            "{path}: {broken:?}"
        );
    }
    let unknown = bounded(session.get(&server.url("/unknown")).send())
        .await
        .unwrap();
    assert_eq!(unknown.body.as_ref(), PAGE);
    assert_eq!(unknown.header("content-encoding"), Some("compress"));
}

#[tokio::test]
async fn a_page_in_another_charset_keeps_its_bytes_and_content_type_for_the_caller() {
    let server = coded(Quirk::None).await;
    let page = bounded(server.session().get(&server.url("/latin")).send())
        .await
        .unwrap();
    assert_eq!(page.body.as_ref(), LATIN);
    assert_eq!(
        page.header("content-type"),
        Some("text/html; charset=windows-1252")
    );
}

/// Reads every coding from a server of `quirk` and checks each attempt counted the bytes that
/// arrived, before decoding, over `protocol`.
async fn meters_each(quirk: Quirk, protocol: Protocol) {
    let server = coded(quirk).await;
    let session = server.chrome().build().unwrap();
    for (_, kind) in CODINGS {
        let page = bounded(session.get(&server.url(&format!("/{kind}"))).send()).await;
        let last = page.unwrap().attempts.pop().unwrap();
        assert_eq!(last.encoded_body_len, Some(encoded(kind).len()), "{kind}");
        assert_eq!(last.protocol, Some(protocol));
    }
}

#[tokio::test]
async fn the_bytes_on_the_wire_are_metered_before_decoding_on_each_attempt() {
    meters_each(Quirk::None, Protocol::H2).await;
    meters_each(Quirk::Http1, Protocol::Http1).await;
}
