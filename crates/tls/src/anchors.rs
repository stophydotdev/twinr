//! The certificates behind the trust anchor IDs Chrome sends, from Chromium's
//! `net/data/ssl/chrome_root_store` (`root_store.textproto` maps each ID to a certificate in
//! `root_store.certs` or `additional.certs`). Chrome trusts each one as an anchor, so a server
//! that honours `trust_anchors` may send a chain that stops below it: twinr trusts the same
//! certificates for the IDs a spec sends, as intermediates only: they help build a path, but
//! the path still has to reach a root twinr trusts, with every constraint checked.

use std::fmt::Write as _;

use boring::ssl::SslConnectorBuilder;
use boring::x509::X509;

use crate::codepoint::TrustAnchorId;
use crate::error::Error;
use crate::ffi;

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

/// Offers the certificate behind each of `ids` that twinr knows as an extra intermediate in
/// every verification the connector runs.
pub(crate) fn install(
    builder: &mut SslConnectorBuilder,
    ids: &[TrustAnchorId],
) -> Result<(), Error> {
    let mut certificates = Vec::new();
    for id in ids {
        let hex = id.0.iter().fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").ok();
            hex
        });
        if let Some((_, pem)) = ANCHORS.iter().find(|(known, _)| *known == hex) {
            certificates.push(X509::from_pem(pem.as_bytes())?);
        }
    }
    if !certificates.is_empty() {
        builder.set_cert_verify_callback(move |context| {
            ffi::verify_with_intermediates(context, &certificates)
        });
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
        let profile = include_str!("../../../profiles/chrome/159.json");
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

#[cfg(test)]
mod intermediates {
    use boring::stack::Stack;
    use boring::x509::store::X509StoreBuilder;
    use boring::x509::{X509, X509StoreContext};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    use crate::ffi;

    fn ca(name: &str, path_len: Option<u8>) -> (CertificateParams, KeyPair) {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = IsCa::Ca(path_len.map_or(
            BasicConstraints::Unconstrained,
            BasicConstraints::Constrained,
        ));
        (params, KeyPair::generate().unwrap())
    }

    fn signed(params: &CertificateParams, key: &KeyPair, issuer: &Issuer<'_, &KeyPair>) -> X509 {
        X509::from_der(params.signed_by(key, issuer).unwrap().der()).unwrap()
    }

    /// Whether `leaf` with `sent` verifies against `root` alone, `extra` offered as intermediates.
    fn verifies(root: &X509, leaf: &X509, sent: &[X509], extra: &[X509]) -> bool {
        let mut store = X509StoreBuilder::new().unwrap();
        store.add_cert(root.clone()).unwrap();
        let store = store.build();
        let mut chain = Stack::new().unwrap();
        for cert in sent {
            chain.push(cert.clone()).unwrap();
        }
        let mut context = X509StoreContext::new().unwrap();
        let verify = |started: &mut boring::x509::X509StoreContextRef| {
            Ok(ffi::verify_with_intermediates(started, extra))
        };
        context.init(&store, leaf, &chain, verify).unwrap()
    }

    #[test]
    fn an_extra_intermediate_completes_a_path_but_keeps_its_constraints() {
        let (root_params, root_key) = ca("root", None);
        let root = X509::from_der(root_params.self_signed(&root_key).unwrap().der()).unwrap();
        let root_issuer = Issuer::new(root_params, &root_key);
        let (middle_params, middle_key) = ca("middle", Some(0));
        let middle = signed(&middle_params, &middle_key, &root_issuer);
        let middle_issuer = Issuer::new(middle_params, &middle_key);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_params = CertificateParams::new(vec!["example.test".to_owned()]).unwrap();
        let leaf = signed(&leaf_params, &leaf_key, &middle_issuer);
        assert!(!verifies(&root, &leaf, &[], &[]));
        assert!(verifies(&root, &leaf, &[], std::slice::from_ref(&middle)));
        let (sub_params, sub_key) = ca("sub", None);
        let sub = signed(&sub_params, &sub_key, &middle_issuer);
        let below_sub = signed(&leaf_params, &leaf_key, &Issuer::new(sub_params, &sub_key));
        assert!(
            !verifies(&root, &below_sub, &[sub], std::slice::from_ref(&middle)),
            "pathlen 0 holds"
        );
        let (other_params, other_key) = ca("other root", None);
        let other = X509::from_der(other_params.self_signed(&other_key).unwrap().der()).unwrap();
        assert!(
            !verifies(&other, &leaf, &[], &[middle]),
            "an intermediate is no root"
        );
    }
}
