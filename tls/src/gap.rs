//! What stock BoringSSL, through the safe `boring` API, cannot send: the gap a patched build closes.

use std::fmt;

use crate::codepoint::{CipherSuite, ExtensionType, NamedGroup};
use crate::protocol::{CertCompression, TlsVersion};
use crate::spec::TlsSpec;

/// One way the ClientHello stock BoringSSL would send differs from the [`TlsSpec`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gap {
    /// The spec lists this extension; stock BoringSSL cannot send it, or not at these versions.
    MissingExtension(ExtensionType),
    /// Stock BoringSSL always sends this extension at these versions; the spec leaves it out.
    ExtraExtension(ExtensionType),
    /// The listed order is not one BoringSSL's built-in extension order produces.
    ExtensionOrder,
    /// BoringSSL does not implement this cipher suite.
    CipherSuite(CipherSuite),
    /// The TLS 1.3 suites are not first, or not BoringSSL's built-in order: `0x1301`, `0x1302`,
    /// `0x1303`. On CPUs without AES instructions BoringSSL puts `0x1303` first, which this check
    /// cannot see.
    Tls13CipherSuites,
    /// BoringSSL does not implement this group.
    Group(NamedGroup),
    /// The key share groups are not BoringSSL's default pick: the first group, then the first later
    /// group on the other side of the post-quantum line.
    KeyShares,
    /// BoringSSL rejected a signature scheme in the list.
    SignatureSchemes,
    /// BoringSSL only offers `psk_dhe_ke`.
    PskModes,
    /// The safe `boring` API has no constant for this algorithm.
    CertCompression(CertCompression),
    /// BoringSSL never pads to 512 bytes. With GREASE off and extensions permuted it adds a
    /// one-byte `padding` extension whenever an empty extension lands last.
    Padding,
}

impl fmt::Display for Gap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingExtension(kind) => write!(formatter, "cannot send extension {kind}"),
            Self::ExtraExtension(kind) => write!(formatter, "cannot leave out extension {kind}"),
            Self::ExtensionOrder => formatter.write_str("cannot send extensions in this order"),
            Self::CipherSuite(suite) => write!(formatter, "unknown cipher suite {suite}"),
            Self::Tls13CipherSuites => formatter.write_str("cannot order TLS 1.3 cipher suites"),
            Self::Group(group) => write!(formatter, "unknown group {group}"),
            Self::KeyShares => formatter.write_str("cannot choose key share groups"),
            Self::SignatureSchemes => formatter.write_str("unknown signature scheme"),
            Self::PskModes => formatter.write_str("cannot choose PSK modes"),
            Self::CertCompression(algorithm) => {
                write!(
                    formatter,
                    "cannot offer {algorithm:?} certificate compression"
                )
            }
            Self::Padding => formatter.write_str("cannot follow this padding policy"),
        }
    }
}

/// BoringSSL's built-in extension order, from `kExtensions` in `ssl/extensions.cc`.
const BORING_ORDER: [u16; 27] = [
    0, 0xfe0d, 23, 0xff01, 10, 11, 35, 16, 5, 13, 13_172, 18, 30_032, 14, 51, 45, 42, 43, 44, 57,
    0xffa5, 27, 34, 17_613, 17_513, 47, 0xca34,
];

/// Post-quantum groups, from `is_post_quantum_group` in BoringSSL with Cloudflare's PQ patch.
const POST_QUANTUM_GROUPS: [u16; 4] = [0x11ec, 0x0202, 0x6399, 0xfe32];

/// Group names `SSL_CTX_set1_curves_list` accepts, from `kNamedGroups` in `ssl/ssl_key_share.cc`.
const GROUP_NAMES: [(u16, &str); 8] = [
    (0x0017, "P-256"),
    (0x0018, "P-384"),
    (0x0019, "P-521"),
    (0x001d, "X25519"),
    (0x11ec, "X25519MLKEM768"),
    (0x0202, "MLKEM1024"),
    (0x6399, "X25519Kyber768Draft00"),
    (0xfe32, "P256Kyber768Draft00"),
];

pub(crate) fn group_name(group: NamedGroup) -> Option<&'static str> {
    GROUP_NAMES
        .iter()
        .find(|(id, _)| *id == group.0)
        .map(|(_, name)| *name)
}

pub(crate) fn default_key_shares(groups: &[NamedGroup]) -> Vec<NamedGroup> {
    let is_post_quantum = |group: &NamedGroup| POST_QUANTUM_GROUPS.contains(&group.0);
    let Some((first, rest)) = groups.split_first() else {
        return Vec::new();
    };
    let other_side = rest
        .iter()
        .find(|group| is_post_quantum(group) != is_post_quantum(first));
    std::iter::once(first).chain(other_side).copied().collect()
}

/// Whether stock BoringSSL sends this extension: `Some(true)` always, `Some(false)` never, `None` when
/// the spec's settings decide.
fn boring_sends(kind: ExtensionType, spec: &TlsSpec) -> Option<bool> {
    let offers_tls12 = spec.min_version <= TlsVersion::Tls12;
    let offers_tls13 = spec.max_version >= TlsVersion::Tls13;
    match kind.0 {
        10 | 13 => Some(true),
        23 | 11 | 0xff01 => Some(offers_tls12),
        51 | 45 | 43 => Some(offers_tls13),
        35 => (!offers_tls12).then_some(false),
        0 | 5 | 16 | 18 | 27 | 0xfe0d => None,
        _ => Some(false),
    }
}

const ALWAYS_CANDIDATES: [u16; 8] = [10, 13, 23, 11, 0xff01, 51, 45, 43];

pub(crate) fn presence_gaps(spec: &TlsSpec) -> Vec<Gap> {
    let listed = spec.extensions.iter().map(crate::spec::Extension::kind);
    let missing = listed
        .filter(|kind| boring_sends(*kind, spec) == Some(false))
        .map(Gap::MissingExtension);
    let extra = ALWAYS_CANDIDATES
        .into_iter()
        .map(ExtensionType)
        .filter(|kind| boring_sends(*kind, spec) == Some(true) && spec.extension(*kind).is_none())
        .map(Gap::ExtraExtension);
    missing.chain(extra).collect()
}

pub(crate) fn order_follows_boring(spec: &TlsSpec) -> bool {
    let positions: Vec<usize> = spec
        .extensions
        .iter()
        .filter_map(|extension| {
            BORING_ORDER
                .iter()
                .position(|kind| *kind == extension.kind().0)
        })
        .collect();
    positions.is_sorted()
}

#[cfg(test)]
mod tests {
    use super::default_key_shares;
    use crate::NamedGroup;

    fn groups(ids: &[u16]) -> Vec<NamedGroup> {
        ids.iter().copied().map(NamedGroup).collect()
    }

    #[test]
    fn default_key_shares_pair_one_post_quantum_with_one_classical_group() {
        assert_eq!(
            default_key_shares(&groups(&[0x11ec, 0x001d, 0x0017])),
            groups(&[0x11ec, 0x001d])
        );
        assert_eq!(
            default_key_shares(&groups(&[0x001d, 0x0017, 0x11ec])),
            groups(&[0x001d, 0x11ec])
        );
        assert_eq!(
            default_key_shares(&groups(&[0x001d, 0x0017])),
            groups(&[0x001d])
        );
    }
}
