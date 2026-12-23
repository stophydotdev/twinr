//! The certificates behind the trust anchor IDs Chrome sends, from Chromium's
//! `net/data/ssl/chrome_root_store` (`root_store.textproto` maps each ID to a certificate in
//! `root_store.certs` or `additional.certs`). Chrome trusts each one as an anchor, so a server
//! that honours `trust_anchors` may send a chain that stops below it: twinr trusts the same
//! certificates for the IDs a spec sends, as intermediates only: they help build a path, but
//! the path still has to reach a root twinr trusts, with every constraint checked.

use std::fmt::Write as _;
use std::sync::LazyLock;

use crate::tls::codepoint::TrustAnchorId;
use crate::tls::ffi::{Certificate, Context};

/// Each trust anchor ID as its hex wire bytes, and its certificate in DER, which parses in half
/// the time PEM does.
const ANCHORS: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/anchors.rs"));

/// Every certificate in [`ANCHORS`] with its ID, parsed once per process.
static PARSED: LazyLock<Vec<(&str, Certificate)>> = LazyLock::new(|| {
    let parsed = ANCHORS
        .iter()
        .map(|(id, der)| (*id, Certificate::from_der(der)));
    parsed
        .filter_map(|(id, certificate)| Some((id, certificate.ok()?)))
        .collect()
});

/// Parses the trust anchor certificates now, so the first handshake that offers them does not.
pub fn warm_anchors() {
    LazyLock::force(&PARSED);
}

/// Offers the certificate behind each of `ids` that twinr knows as an extra intermediate in
/// every verification the connector runs. They are picked from [`PARSED`] at the first
/// verification, so building a connector parses none.
pub(crate) fn install(context: &mut Context, ids: &[TrustAnchorId]) {
    let wanted: Vec<String> = (ids.iter())
        .map(|id| {
            id.0.iter().fold(String::new(), |mut hex, byte| {
                write!(hex, "{byte:02x}").ok();
                hex
            })
        })
        .filter(|hex| ANCHORS.iter().any(|(known, _)| known == hex))
        .collect();
    if wanted.is_empty() {
        return;
    }
    context.set_intermediates(move || {
        let found = PARSED
            .iter()
            .filter(|(id, _)| wanted.iter().any(|hex| hex == id));
        found.map(|(_, certificate)| certificate.clone()).collect()
    });
}

#[cfg(test)]
mod tests {
    use super::ANCHORS;
    use crate::tls::ffi::Certificate;

    #[test]
    fn every_anchor_parses_and_chromes_ids_all_have_one() {
        for (id, der) in ANCHORS {
            Certificate::from_der(der).unwrap_or_else(|error| panic!("{id}: {error}"));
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

#[cfg(test)]
mod intermediates {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    use crate::tls::ffi::Certificate;
    use crate::tls::ffi::testing::verifies;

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

    fn signed(
        params: &CertificateParams,
        key: &KeyPair,
        issuer: &Issuer<'_, &KeyPair>,
    ) -> Certificate {
        Certificate::from_der(params.signed_by(key, issuer).unwrap().der()).unwrap()
    }

    #[test]
    fn an_extra_intermediate_completes_a_path_but_keeps_its_constraints() {
        let (root_params, root_key) = ca("root", None);
        let root =
            Certificate::from_der(root_params.self_signed(&root_key).unwrap().der()).unwrap();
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
        let other =
            Certificate::from_der(other_params.self_signed(&other_key).unwrap().der()).unwrap();
        assert!(
            !verifies(&other, &leaf, &[], &[middle]),
            "an intermediate is no root"
        );
    }
}
