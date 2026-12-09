//! The self-check reads ALPS and `trust_anchors` data, not just their presence.

use super::{data_kinds, each_extension};
use crate::check::{PROBE_HOST, compare};
use crate::hello::Codepoint;
use crate::spec::Extension;
use crate::testing::{self, ALPS, TRUST_ANCHORS, alps_at, chromium_156};
use crate::{
    Alpn, AlpsCodepoint, Error, ExtensionType, Gap, Roots, TlsConnector, TlsSpec, TrustAnchorId,
};

/// The gaps the self-check finds between `listed` and the ClientHello Chromium 156's connector sends.
async fn against_chromium(listed: &TlsSpec) -> Vec<Gap> {
    let connector = TlsConnector::new(&chromium_156(), &Roots::System).unwrap();
    let (_, hello) = testing::capture(&connector, PROBE_HOST).await;
    let mut gaps = Vec::new();
    compare(listed, &hello, &mut gaps);
    gaps
}

fn trust_anchors(change: impl Fn(&mut Vec<TrustAnchorId>)) -> TlsSpec {
    each_extension(|extension| {
        if let Extension::TrustAnchors { ids } = extension {
            change(ids);
        }
    })
}

fn alps_with_http11() -> TlsSpec {
    each_extension(|extension| {
        if let Extension::ApplicationSettings { protocols, .. } = extension {
            protocols.push(Alpn::Http11);
        }
    })
}

#[tokio::test]
async fn the_sent_spec_matches_itself() {
    assert_eq!(against_chromium(&chromium_156()).await, []);
}

#[tokio::test]
async fn other_trust_anchors_than_were_sent_are_a_data_gap() {
    let changes: [fn(&mut Vec<TrustAnchorId>); 3] = [
        |ids| ids.swap(0, 1),
        |ids| drop(ids.pop()),
        |ids| ids.push(TrustAnchorId(vec![0x2a])),
    ];
    for change in changes {
        let gaps = against_chromium(&trust_anchors(change)).await;
        assert_eq!(
            data_kinds(&gaps),
            [Codepoint::Value(TRUST_ANCHORS)],
            "{gaps:?}"
        );
    }
}

#[tokio::test]
async fn other_alps_protocols_or_codepoint_than_were_sent_are_gaps() {
    let gaps = against_chromium(&alps_with_http11()).await;
    assert_eq!(data_kinds(&gaps), [Codepoint::Value(ALPS)], "{gaps:?}");
    assert_eq!(
        against_chromium(&alps_at(chromium_156(), AlpsCodepoint::Old)).await,
        [
            Gap::MissingExtension(ExtensionType(17_513)),
            Gap::ExtraExtension(ExtensionType(ALPS)),
        ]
    );
}

#[test]
fn a_trust_anchor_id_boringssl_refuses_fails_the_build() {
    let spec = trust_anchors(|ids| ids.push(TrustAnchorId(vec![0x82])));
    let result = TlsConnector::new(&spec, &Roots::System);
    assert!(
        matches!(&result, Err(Error::Tls(stack)) if stack.to_string().contains("INVALID_TRUST_ANCHOR_LIST")),
        "{:?}",
        result.err()
    );
}
