//! Whether one extension's data, as BoringSSL sent it, carries what the spec lists.

use crate::check::{PROBE_HOST, Wanted};
use crate::codepoint::TrustAnchorId;
use crate::hello::{Codepoint, Ech, ExtensionBody, StatusRequest};
use crate::spec::Extension;

/// Whether `sent` carries `listed`. Key shares are compared by group, since their bytes are
/// fresh per connection, and ECH by kind, since its GREASE payload is random.
pub(super) fn carries(listed: &Extension, sent: &ExtensionBody, wanted: &Wanted<'_>) -> bool {
    match (listed, sent) {
        (Extension::ServerName, ExtensionBody::ServerNames(names)) => names == &[PROBE_HOST],
        (
            Extension::ExtendedMasterSecret | Extension::SignedCertificateTimestamp,
            ExtensionBody::Data(empty),
        )
        | (Extension::RenegotiationInfo, ExtensionBody::RenegotiatedConnection(empty))
        | (Extension::SessionTicket, ExtensionBody::Ticket(empty)) => empty.0.is_empty(),
        (Extension::EcPointFormats, ExtensionBody::Formats(formats)) => formats == &[0],
        (Extension::StatusRequest, ExtensionBody::StatusRequest(request)) => is_ocsp(request),
        (Extension::SupportedGroups { groups }, ExtensionBody::Groups(sent)) => {
            *sent == wanted.groups(groups)
        }
        (Extension::KeyShare { groups }, ExtensionBody::KeyShares(shares)) => shares
            .iter()
            .map(|share| share.group)
            .eq(wanted.groups(groups)),
        (Extension::SignatureAlgorithms { schemes }, ExtensionBody::Algorithms(sent)) => {
            *sent == wanted.schemes(schemes)
        }
        (Extension::DelegatedCredentials { schemes }, ExtensionBody::Algorithms(sent)) => sent
            .iter()
            .copied()
            .eq(schemes.iter().map(|scheme| Codepoint::Value(scheme.0))),
        (Extension::CompressCertificate { algorithms }, ExtensionBody::Algorithms(sent)) => {
            *sent == wanted.algorithms(algorithms)
        }
        (
            Extension::Alpn { protocols } | Extension::ApplicationSettings { protocols, .. },
            ExtensionBody::Protocols(sent),
        ) => sent
            .iter()
            .map(String::as_bytes)
            .eq(protocols.iter().map(|protocol| protocol.id())),
        (Extension::PskKeyExchangeModes { modes }, ExtensionBody::Modes(sent)) => sent
            .iter()
            .copied()
            .eq(modes.iter().map(|mode| mode.wire())),
        (Extension::SupportedVersions, ExtensionBody::Versions(sent)) => *sent == wanted.versions(),
        (Extension::EncryptedClientHello, ExtensionBody::Ech(Ech::Outer { .. })) => true,
        (Extension::TrustAnchors { ids }, ExtensionBody::Data(sent)) => {
            Some(&sent.0) == trust_anchor_list(ids).as_ref()
        }
        (Extension::RecordSizeLimit { limit }, ExtensionBody::Limit(sent)) => sent == limit,
        _ => false,
    }
}

fn is_ocsp(request: &StatusRequest) -> bool {
    request.status_type == 1
        && request.responder_id_list.0.is_empty()
        && request.request_extensions.0.is_empty()
}

/// The `trust_anchors` data for `ids`: a 16-bit length, then each ID behind an 8-bit length.
fn trust_anchor_list(ids: &[TrustAnchorId]) -> Option<Vec<u8>> {
    let mut list = Vec::new();
    for id in ids {
        list.push(u8::try_from(id.0.len()).ok()?);
        list.extend_from_slice(&id.0);
    }
    let length = u16::try_from(list.len()).ok()?.to_be_bytes();
    Some(length.into_iter().chain(list).collect())
}
