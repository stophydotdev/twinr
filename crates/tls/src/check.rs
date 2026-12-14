use std::io::{self, Read, Write};

use boring::ssl::{HandshakeError, Ssl};

use crate::codepoint::{ExtensionType, TrustAnchorId};
use crate::error::Error;
use crate::gap::Gap;
use crate::hello::{self, ClientHello, Codepoint, Ech, ExtensionBody, ExtensionView, is_grease};
use crate::protocol::TlsVersion;
use crate::spec::{Extension, ExtensionOrder, Padding, TlsSpec};

pub(crate) const PROBE_HOST: &str = "probe.invalid";
/// `initial_source_connection_id`, empty: what the probe of a QUIC spec sends.
pub(crate) const PROBE_TRANSPORT_PARAMETERS: &[u8] = &[0x0f, 0x00];
const AEAD_AES_128_GCM: u16 = 1;
const AEAD_CHACHA20: u16 = 3;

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
        && !spec.is_quic()
        && sent.iter().any(|extension| extension.data.is_empty());
    let padded = hello.extension(hello::kind::PADDING).is_some();
    let short = hello
        .to_bytes()
        .is_ok_and(|message| (0x100..0x200).contains(&message.len()));
    let unfollowed = match spec.padding {
        Padding::Never => padded || may_pad,
        Padding::To512 => short,
    };
    if unfollowed {
        gaps.push(Gap::Padding);
    }
    gaps
}

/// `spec` less what `refused` names, which BoringSSL therefore leaves out: unknown suites, groups
/// and schemes.
fn sendable(spec: &TlsSpec, refused: &[Gap]) -> TlsSpec {
    let mut spec = spec.clone();
    spec.cipher_suites
        .retain(|suite| !refused.contains(&Gap::CipherSuite(*suite)));
    for extension in &mut spec.extensions {
        match extension {
            Extension::SupportedGroups { groups } | Extension::KeyShare { groups } => {
                groups.retain(|group| !refused.contains(&Gap::Group(*group)));
            }
            Extension::SignatureAlgorithms { schemes, .. } => {
                schemes.retain(|scheme| !refused.contains(&Gap::SignatureScheme(*scheme)));
            }
            Extension::ServerName
            | Extension::ExtendedMasterSecret
            | Extension::RenegotiationInfo
            | Extension::EcPointFormats
            | Extension::SessionTicket
            | Extension::Alpn { .. }
            | Extension::StatusRequest
            | Extension::SignedCertificateTimestamp
            | Extension::PskKeyExchangeModes { .. }
            | Extension::SupportedVersions
            | Extension::CompressCertificate { .. }
            | Extension::ApplicationSettings { .. }
            | Extension::EncryptedClientHello { .. }
            | Extension::TrustAnchors { .. }
            | Extension::RecordSizeLimit { .. }
            | Extension::QuicTransportParameters
            | Extension::DelegatedCredentials { .. } => {}
        }
    }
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
        (Extension::SignatureAlgorithms { schemes, grease }, ExtensionBody::Algorithms(sent)) => {
            let schemes = schemes.iter().map(|scheme| scheme.0);
            let expected = if *grease {
                greased(spec, schemes)
            } else {
                schemes.map(Codepoint::Value).collect()
            };
            *sent == expected
        }
        (Extension::DelegatedCredentials { schemes }, ExtensionBody::Algorithms(sent)) => {
            let schemes = schemes.iter().map(|scheme| Codepoint::Value(scheme.0));
            sent.iter().copied().eq(schemes)
        }
        (Extension::CompressCertificate { algorithms }, ExtensionBody::Algorithms(sent)) => {
            let algorithms = algorithms.iter().map(|algorithm| algorithm.wire().into());
            sent.iter().copied().eq(algorithms)
        }
        (Extension::Alpn { protocols }, ExtensionBody::Protocols(sent)) => {
            let protocols = protocols.iter().map(|protocol| protocol.id());
            sent.iter().map(String::as_bytes).eq(protocols)
        }
        (Extension::ApplicationSettings { protocols, .. }, ExtensionBody::Protocols(sent)) => {
            let protocols = protocols.iter().map(|alps| alps.protocol.id());
            sent.iter().map(String::as_bytes).eq(protocols)
        }
        (Extension::PskKeyExchangeModes { modes }, ExtensionBody::Modes(sent)) => sent
            .iter()
            .copied()
            .eq(modes.iter().map(|mode| mode.wire())),
        (Extension::SupportedVersions, ExtensionBody::Versions(sent)) => {
            *sent == greased(spec, versions.map(TlsVersion::wire))
        }
        (
            Extension::EncryptedClientHello {
                payload_length,
                random_aead,
            },
            ExtensionBody::Ech(Ech::Outer {
                aead,
                payload_length: sent,
                ..
            }),
        ) => {
            payload_length.is_none_or(|length| usize::from(length) == *sent)
                && (!random_aead || [AEAD_AES_128_GCM, AEAD_CHACHA20].contains(aead))
        }
        (Extension::TrustAnchors { ids }, ExtensionBody::Data(sent)) => holds(&sent.0, ids),
        (Extension::RecordSizeLimit { limit }, ExtensionBody::Limit(sent)) => sent == limit,
        (Extension::QuicTransportParameters, ExtensionBody::Data(sent)) => is_probe(sent),
        _ => false,
    }
}

/// Whether `sent` is the transport parameters the probe of a QUIC spec offered.
fn is_probe(sent: &hello::Hex) -> bool {
    sent.0 == PROBE_TRANSPORT_PARAMETERS
}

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
