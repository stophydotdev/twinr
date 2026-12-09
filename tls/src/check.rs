//! The self-check: the ClientHello a configured `SSL` sends, generated in memory and compared
//! field by field with its spec.

use std::io::{self, Read, Write};

use boring::ssl::{HandshakeError, Ssl};

use crate::codepoint::{ExtensionType, TrustAnchorId};
use crate::error::Error;
use crate::gap::Gap;
use crate::hello::{self, ClientHello, Codepoint, Ech, ExtensionBody, ExtensionView, is_grease};
use crate::protocol::TlsVersion;
use crate::spec::{Extension, ExtensionOrder, Padding, TlsSpec};

/// The host the self-check dials. Any DNS name does: SNI must carry it and nothing else.
pub(crate) const PROBE_HOST: &str = "probe.invalid";

/// A peer that takes every byte and never answers, so the handshake stops after its first flight.
#[derive(Default)]
struct Silent(Vec<u8>);

impl Read for Silent {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }
}

impl Write for Silent {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Starts a handshake on `ssl` against a silent peer and parses the ClientHello it wrote.
pub(crate) fn client_hello(ssl: Ssl) -> Result<ClientHello, Error> {
    let written = match ssl.connect(Silent::default()) {
        Err(HandshakeError::WouldBlock(waiting)) => waiting.get_ref().0.clone(),
        Err(HandshakeError::SetupFailure(stack)) => return Err(Error::Tls(stack)),
        Err(HandshakeError::Failure(failed)) => {
            return Err(Error::Handshake(failed.error().to_string()));
        }
        Ok(_) => {
            return Err(Error::Handshake(
                "a silent peer completed the handshake".to_owned(),
            ));
        }
    };
    hello::read_client_hello(&mut written.as_slice())
        .and_then(|records| ClientHello::parse(&records.message))
        .map_err(|error| Error::Handshake(format!("unreadable ClientHello: {error}")))
}

/// Every way `hello` differs from `spec`, apart from what varies per connection: GREASE values,
/// the order of permuted extensions, randoms, key share bytes and the ECH GREASE payload. What
/// `refused` already names is not expected on the wire.
pub(crate) fn compare(spec: &TlsSpec, hello: &ClientHello, refused: &[Gap]) -> Vec<Gap> {
    let spec = &sendable(spec, refused);
    let mut gaps = Vec::new();
    let suites: Vec<Codepoint> = hello
        .cipher_suites
        .iter()
        .map(|&suite| suite.into())
        .collect();
    if suites != greased(spec, spec.cipher_suites.iter().map(|suite| suite.0)) {
        gaps.push(Gap::CipherSuites(suites));
    }
    let sent: Vec<&hello::Extension> = hello
        .extensions()
        .iter()
        .filter(|extension| !is_grease(extension.kind) && extension.kind != hello::kind::PADDING)
        .collect();
    let find_sent = |kind: u16| sent.iter().find(|extension| extension.kind == kind);
    for listed in &spec.extensions {
        let Some(extension) = find_sent(listed.kind().0) else {
            gaps.push(Gap::MissingExtension(listed.kind()));
            continue;
        };
        let view = ExtensionView::new(extension);
        if !carries(spec, listed, &view.body) {
            gaps.push(Gap::ExtensionData(view));
        }
    }
    let is_listed = |kind: &u16| spec.extension(ExtensionType(*kind)).is_some();
    let sent_kinds = sent.iter().map(|extension| extension.kind);
    let extra = sent_kinds.clone().filter(|kind| !is_listed(kind));
    gaps.extend(extra.map(|kind| Gap::ExtraExtension(ExtensionType(kind))));
    let listed_kinds = spec.extensions.iter().map(|listed| listed.kind().0);
    let listed_order = listed_kinds.filter(|kind| find_sent(*kind).is_some());
    if spec.extension_order == ExtensionOrder::Listed
        && !sent_kinds.filter(is_listed).eq(listed_order)
    {
        gaps.push(Gap::ExtensionOrder);
    }
    let may_pad = spec.extension_order == ExtensionOrder::Permuted
        && !spec.grease
        && sent.iter().any(|extension| extension.data.is_empty());
    let padded = hello.extension(hello::kind::PADDING).is_some();
    if spec.padding == Padding::Never && (padded || may_pad) {
        gaps.push(Gap::Padding);
    }
    gaps
}

/// `spec` less what `refused` names, which BoringSSL therefore leaves out: unknown suites, groups
/// and schemes, and `compress_certificate` once it knows none of the algorithms.
fn sendable(spec: &TlsSpec, refused: &[Gap]) -> TlsSpec {
    let mut spec = spec.clone();
    spec.cipher_suites
        .retain(|suite| !refused.contains(&Gap::CipherSuite(*suite)));
    spec.extensions.retain_mut(|extension| {
        if let Extension::SupportedGroups { groups } | Extension::KeyShare { groups } = extension {
            groups.retain(|group| !refused.contains(&Gap::Group(*group)));
        } else if let Extension::SignatureAlgorithms { schemes } = extension {
            schemes.retain(|scheme| !refused.contains(&Gap::SignatureScheme(*scheme)));
        } else if let Extension::CompressCertificate { algorithms } = extension
            && !algorithms.is_empty()
        {
            algorithms.retain(|algorithm| !refused.contains(&Gap::CertCompression(*algorithm)));
            return !algorithms.is_empty();
        }
        true
    });
    spec
}

/// `values` behind the GREASE value BoringSSL puts first when `spec` asks for GREASE.
fn greased(spec: &TlsSpec, values: impl Iterator<Item = u16>) -> Vec<Codepoint> {
    let grease = spec.grease.then_some(Codepoint::Grease);
    grease
        .into_iter()
        .chain(values.map(Codepoint::Value))
        .collect()
}

/// Whether `sent` carries `listed`. Key shares are compared by group, since their bytes are
/// fresh per connection, and ECH by kind, since its GREASE payload is random.
fn carries(spec: &TlsSpec, listed: &Extension, sent: &ExtensionBody) -> bool {
    let versions = [
        TlsVersion::Tls13,
        TlsVersion::Tls12,
        TlsVersion::Tls11,
        TlsVersion::Tls10,
    ]
    .into_iter()
    .filter(|version| (spec.min_version..=spec.max_version).contains(version));
    match (listed, sent) {
        (Extension::ServerName, ExtensionBody::ServerNames(names)) => names == &[PROBE_HOST],
        (
            Extension::ExtendedMasterSecret | Extension::SignedCertificateTimestamp,
            ExtensionBody::Data(empty),
        )
        | (Extension::RenegotiationInfo, ExtensionBody::RenegotiatedConnection(empty))
        | (Extension::SessionTicket, ExtensionBody::Ticket(empty)) => empty.0.is_empty(),
        (Extension::EcPointFormats, ExtensionBody::Formats(formats)) => formats == &[0],
        (Extension::StatusRequest, ExtensionBody::StatusRequest(ocsp)) => {
            ocsp.status_type == 1
                && ocsp.responder_id_list.0.is_empty()
                && ocsp.request_extensions.0.is_empty()
        }
        (Extension::SupportedGroups { groups }, ExtensionBody::Groups(sent)) => {
            *sent == greased(spec, groups.iter().map(|group| group.0))
        }
        (Extension::KeyShare { groups }, ExtensionBody::KeyShares(shares)) => shares
            .iter()
            .map(|share| share.group)
            .eq(greased(spec, groups.iter().map(|group| group.0))),
        (Extension::SignatureAlgorithms { schemes }, ExtensionBody::Algorithms(sent)) => {
            *sent == greased(spec, schemes.iter().map(|scheme| scheme.0))
        }
        (Extension::DelegatedCredentials { schemes }, ExtensionBody::Algorithms(sent)) => {
            let schemes = schemes.iter().map(|scheme| Codepoint::Value(scheme.0));
            sent.iter().copied().eq(schemes)
        }
        (Extension::CompressCertificate { algorithms }, ExtensionBody::Algorithms(sent)) => {
            let algorithms = algorithms.iter().map(|algorithm| algorithm.wire().into());
            sent.iter().copied().eq(algorithms)
        }
        (
            Extension::Alpn { protocols } | Extension::ApplicationSettings { protocols, .. },
            ExtensionBody::Protocols(sent),
        ) => {
            let protocols = protocols.iter().map(|protocol| protocol.id());
            sent.iter().map(String::as_bytes).eq(protocols)
        }
        (Extension::PskKeyExchangeModes { modes }, ExtensionBody::Modes(sent)) => sent
            .iter()
            .copied()
            .eq(modes.iter().map(|mode| mode.wire())),
        (Extension::SupportedVersions, ExtensionBody::Versions(sent)) => {
            *sent == greased(spec, versions.map(TlsVersion::wire))
        }
        (Extension::EncryptedClientHello, ExtensionBody::Ech(Ech::Outer { .. })) => true,
        (Extension::TrustAnchors { ids }, ExtensionBody::Data(sent)) => holds(&sent.0, ids),
        (Extension::RecordSizeLimit { limit }, ExtensionBody::Limit(sent)) => sent == limit,
        _ => false,
    }
}

/// Whether `data` is the `trust_anchors` list of `ids` behind its 16-bit length.
fn holds(data: &[u8], ids: &[TrustAnchorId]) -> bool {
    let (Some((length, list)), Ok(wire)) =
        (data.split_first_chunk(), TrustAnchorId::wire_list(ids))
    else {
        return false;
    };
    usize::from(u16::from_be_bytes(*length)) == list.len() && *list == wire
}

#[cfg(test)]
mod tests;
