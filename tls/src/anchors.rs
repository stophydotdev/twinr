//! The certificates behind the trust anchor IDs Chrome sends, from Chromium's
//! `net/data/ssl/chrome_root_store` (`root_store.textproto` maps each ID to a certificate in
//! `root_store.certs` or `additional.certs`). Chrome trusts each one as an anchor, so a server
//! that honours `trust_anchors` may send a chain that stops below it: twinr trusts the same
//! certificates for the IDs a spec sends.

use std::fmt::Write as _;

use boring::ssl::SslConnectorBuilder;
use boring::x509::X509;

use crate::codepoint::TrustAnchorId;
use crate::error::Error;

/// Each trust anchor ID as its hex wire bytes, and its certificate.
const ANCHORS: &[(&str, &str)] = &[
    ("82df130201", include_str!("../anchors/82df130201.pem")),
    ("82df130206", include_str!("../anchors/82df130206.pem")),
    ("82df13020d", include_str!("../anchors/82df13020d.pem")),
    ("82df13020e", include_str!("../anchors/82df13020e.pem")),
    ("82df13020f", include_str!("../anchors/82df13020f.pem")),
    ("82df130212", include_str!("../anchors/82df130212.pem")),
    ("82df130213", include_str!("../anchors/82df130213.pem")),
    ("82df130214", include_str!("../anchors/82df130214.pem")),
    (
        "839a648c9b2d0107",
        include_str!("../anchors/839a648c9b2d0107.pem"),
    ),
    (
        "839a648c9b2d0108",
        include_str!("../anchors/839a648c9b2d0108.pem"),
    ),
    (
        "839a648c9b2d0109",
        include_str!("../anchors/839a648c9b2d0109.pem"),
    ),
    (
        "839a648c9b2d010a",
        include_str!("../anchors/839a648c9b2d010a.pem"),
    ),
    (
        "839a648c9b2d010b",
        include_str!("../anchors/839a648c9b2d010b.pem"),
    ),
    (
        "839a648c9b2d010c",
        include_str!("../anchors/839a648c9b2d010c.pem"),
    ),
    (
        "839a648c9b2d010d",
        include_str!("../anchors/839a648c9b2d010d.pem"),
    ),
    (
        "839a648c9b2d0112",
        include_str!("../anchors/839a648c9b2d0112.pem"),
    ),
    (
        "839a648c9b2d0113",
        include_str!("../anchors/839a648c9b2d0113.pem"),
    ),
    ("d6790901", include_str!("../anchors/d6790901.pem")),
    ("d6790904", include_str!("../anchors/d6790904.pem")),
    ("d6790905", include_str!("../anchors/d6790905.pem")),
    ("d6790906", include_str!("../anchors/d6790906.pem")),
    ("d6790907", include_str!("../anchors/d6790907.pem")),
    ("d6790908", include_str!("../anchors/d6790908.pem")),
    ("d679090a", include_str!("../anchors/d679090a.pem")),
    ("d679090b", include_str!("../anchors/d679090b.pem")),
    ("d679090c", include_str!("../anchors/d679090c.pem")),
    ("d679090d", include_str!("../anchors/d679090d.pem")),
    ("d679090f", include_str!("../anchors/d679090f.pem")),
];

/// Adds the certificate behind each of `ids` that twinr knows to the connector's trust store.
pub(crate) fn install(
    builder: &mut SslConnectorBuilder,
    ids: &[TrustAnchorId],
) -> Result<(), Error> {
    for id in ids {
        let hex = id.0.iter().fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").ok();
            hex
        });
        let Some((_, pem)) = ANCHORS.iter().find(|(known, _)| *known == hex) else {
            continue;
        };
        builder
            .cert_store_mut()
            .add_cert(X509::from_pem(pem.as_bytes())?)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use boring::x509::X509;

    use super::ANCHORS;

    #[test]
    fn every_anchor_parses_and_chromes_ids_all_have_one() {
        for (id, pem) in ANCHORS {
            X509::from_pem(pem.as_bytes()).unwrap_or_else(|error| panic!("{id}: {error}"));
        }
        let profile = include_str!("../../profiles/chrome/159.json");
        let ids = profile
            .split("\"ids\": [")
            .nth(1)
            .unwrap()
            .split(']')
            .next()
            .unwrap();
        for id in ids.split(',').map(|id| id.trim().trim_matches('"')) {
            assert!(ANCHORS.iter().any(|(known, _)| *known == id), "{id}");
        }
    }
}
