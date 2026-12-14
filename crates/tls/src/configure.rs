//! A list BoringSSL refuses stays at its default, for the self-check to report.

use boring::ssl::{SslCipher, SslContextBuilder, SslOptions, SslSignatureAlgorithm};

use crate::anchors;
use crate::codepoint::{CipherSuite, ExtensionType, NamedGroup, SignatureScheme, TrustAnchorId};
use crate::compress::{Brotli, Zlib};
use crate::error::{Error, Invalid};
use crate::ffi;
use crate::gap::Gap;
use crate::hello::kind;
use crate::protocol::{Alpn, CertCompression};
use crate::spec::{Extension, ExtensionOrder, TlsSpec};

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

/// Whether `suite` is a TLS 1.3 suite, which BoringSSL orders per connection.
pub(crate) const fn is_tls13(suite: CipherSuite) -> bool {
    suite.0 >> 8 == 0x13
}

/// Whether BoringSSL implements `group`.
pub(crate) fn is_known_group(group: NamedGroup) -> bool {
    GROUP_NAMES.iter().any(|(id, _)| *id == group.0)
}

/// Whether `group` is an RFC 7919 FFDHE group, which BoringSSL does not implement. NSS offers
/// them in `supported_groups` without a key share, and with no DHE suite offered a server can pick
/// one only through a `HelloRetryRequest`, so twinr offers them and fails such a handshake.
pub(crate) const fn is_ffdhe(group: NamedGroup) -> bool {
    matches!(group.0, 0x0100..=0x0104)
}

pub(crate) fn configure(
    builder: &mut SslContextBuilder,
    spec: &TlsSpec,
) -> Result<Vec<Gap>, Error> {
    validate(spec)?;
    builder.set_grease_enabled(spec.grease);
    builder.set_min_proto_version(Some(spec.min_version.boring()))?;
    builder.set_max_proto_version(Some(spec.max_version.boring()))?;
    builder.set_permute_extensions(spec.extension_order == ExtensionOrder::Permuted);
    if !spec.extensions.contains(&Extension::SessionTicket) {
        builder.set_options(SslOptions::NO_TICKET);
    }
    let mut gaps = cipher_suites(builder, &spec.cipher_suites);
    for extension in &spec.extensions {
        gaps.extend(extension_settings(builder, extension)?);
    }
    Ok(gaps)
}

/// Sets the suites below TLS 1.3; each connection orders those of TLS 1.3 itself.
fn cipher_suites(builder: &mut SslContextBuilder, suites: &[CipherSuite]) -> Vec<Gap> {
    let mut gaps = Vec::new();
    let mut below_tls13 = Vec::new();
    for suite in suites {
        match SslCipher::from_value(suite.0) {
            Some(_) if is_tls13(*suite) => {}
            Some(cipher) => below_tls13.push(cipher.name()),
            None => gaps.push(Gap::CipherSuite(*suite)),
        }
    }
    if !below_tls13.is_empty() {
        builder.set_strict_cipher_list(&below_tls13.join(":")).ok();
    }
    gaps
}

fn extension_settings(
    builder: &mut SslContextBuilder,
    extension: &Extension,
) -> Result<Vec<Gap>, Error> {
    match extension {
        Extension::SupportedGroups { groups } => return Ok(curves(builder, groups)),
        Extension::SignatureAlgorithms { schemes, .. } => {
            return Ok(verify_algorithms(builder, schemes));
        }
        Extension::CompressCertificate { algorithms } => {
            for algorithm in algorithms {
                decompressor(builder, *algorithm)?;
            }
        }
        Extension::Alpn { protocols } => {
            let wire: Vec<u8> = protocols
                .iter()
                .flat_map(|protocol| {
                    let id = protocol.id();
                    u8::try_from(id.len()).into_iter().chain(id.iter().copied())
                })
                .collect();
            builder.set_alpn_protos(&wire)?;
        }
        Extension::StatusRequest => builder.enable_ocsp_stapling(),
        Extension::SignedCertificateTimestamp => builder.enable_signed_cert_timestamps(),
        Extension::TrustAnchors { ids } => anchors::install(builder, ids),
        Extension::ServerName
        | Extension::ExtendedMasterSecret
        | Extension::RenegotiationInfo
        | Extension::EcPointFormats
        | Extension::SessionTicket
        | Extension::KeyShare { .. }
        | Extension::PskKeyExchangeModes { .. }
        | Extension::SupportedVersions
        | Extension::ApplicationSettings { .. }
        | Extension::EncryptedClientHello { .. }
        | Extension::RecordSizeLimit { .. }
        | Extension::QuicTransportParameters
        | Extension::DelegatedCredentials { .. } => {}
    }
    Ok(Vec::new())
}

fn curves(builder: &mut SslContextBuilder, groups: &[NamedGroup]) -> Vec<Gap> {
    let name = |group: &NamedGroup| GROUP_NAMES.iter().find(|(id, _)| *id == group.0);
    let unknown = |group: &&NamedGroup| name(group).is_none() && !is_ffdhe(**group);
    let names: Vec<&str> = groups
        .iter()
        .filter_map(name)
        .map(|(_, name)| *name)
        .collect();
    if !names.is_empty() {
        builder.set_curves_list(&names.join(":")).ok();
    }
    groups
        .iter()
        .filter(unknown)
        .map(|group| Gap::Group(*group))
        .collect()
}

fn verify_algorithms(builder: &mut SslContextBuilder, schemes: &[SignatureScheme]) -> Vec<Gap> {
    let algorithm = |scheme: &SignatureScheme| SslSignatureAlgorithm::from(scheme.0);
    let (known, unknown): (Vec<_>, Vec<_>) = schemes.iter().partition(|scheme| {
        builder
            .set_verify_algorithm_prefs(&[algorithm(scheme)])
            .is_ok()
    });
    let known: Vec<SslSignatureAlgorithm> = known.into_iter().map(algorithm).collect();
    builder.set_verify_algorithm_prefs(&known).ok();
    unknown
        .into_iter()
        .map(|scheme| Gap::SignatureScheme(*scheme))
        .collect()
}

fn decompressor(builder: &mut SslContextBuilder, algorithm: CertCompression) -> Result<(), Error> {
    match algorithm {
        CertCompression::Brotli => builder.add_certificate_compression_algorithm(Brotli)?,
        CertCompression::Zlib => builder.add_certificate_compression_algorithm(Zlib)?,
        CertCompression::Zstd => ffi::add_zstd_decompression(builder)?,
    }
    Ok(())
}

fn validate(spec: &TlsSpec) -> Result<(), Invalid> {
    if spec.min_version > spec.max_version {
        return Err(Invalid::VersionRange);
    }
    let kinds: Vec<ExtensionType> = spec.extensions.iter().map(Extension::kind).collect();
    if let Some(&kind) = repeated(&kinds) {
        return Err(Invalid::DuplicateExtension(kind));
    }
    let alpn =
        if let Some(Extension::Alpn { protocols }) = spec.extension(ExtensionType(kind::ALPN)) {
            protocols.as_slice()
        } else {
            &[]
        };
    if let Some(&protocol) = alpn
        .iter()
        .find(|protocol| (**protocol == Alpn::H3) != spec.is_quic())
    {
        return Err(Invalid::AlpnTransport(protocol));
    }
    let contradiction = |extension| contradiction(extension, alpn);
    if let Some(problem) = spec.extensions.iter().find_map(contradiction) {
        return Err(problem);
    }
    if let (
        Some(Extension::SupportedGroups { groups }),
        Some(Extension::KeyShare { groups: shares }),
    ) = (
        spec.extension(ExtensionType(kind::SUPPORTED_GROUPS)),
        spec.extension(ExtensionType(kind::KEY_SHARE)),
    ) {
        let mut offered = groups.iter();
        if !shares
            .iter()
            .all(|share| offered.any(|group| group == share))
        {
            return Err(Invalid::KeyShareNotOffered);
        }
    }
    Ok(())
}

/// What makes `extension` contradict itself or the ALPN protocols `alpn` offers, if anything.
fn contradiction(extension: &Extension, alpn: &[Alpn]) -> Option<Invalid> {
    match extension {
        Extension::CompressCertificate { algorithms } => {
            repeated(algorithms).map(|&algorithm| Invalid::DuplicateCertCompression(algorithm))
        }
        Extension::SignatureAlgorithms { schemes, .. } => {
            repeated(schemes).map(|&scheme| Invalid::DuplicateSignatureScheme(scheme))
        }
        Extension::ApplicationSettings { protocols, .. } => protocols
            .iter()
            .find(|alps| !alpn.contains(&alps.protocol))
            .map(|alps| Invalid::ApplicationSettingsNotOffered(alps.protocol)),
        Extension::TrustAnchors { ids } => TrustAnchorId::wire_list(ids).err(),
        Extension::ServerName
        | Extension::ExtendedMasterSecret
        | Extension::RenegotiationInfo
        | Extension::SupportedGroups { .. }
        | Extension::EcPointFormats
        | Extension::SessionTicket
        | Extension::Alpn { .. }
        | Extension::StatusRequest
        | Extension::SignedCertificateTimestamp
        | Extension::KeyShare { .. }
        | Extension::PskKeyExchangeModes { .. }
        | Extension::SupportedVersions
        | Extension::EncryptedClientHello { .. }
        | Extension::RecordSizeLimit { .. }
        | Extension::QuicTransportParameters
        | Extension::DelegatedCredentials { .. } => None,
    }
}

fn repeated<T: PartialEq>(items: &[T]) -> Option<&T> {
    items.iter().enumerate().find_map(|(index, item)| {
        items
            .iter()
            .take(index)
            .any(|earlier| earlier == item)
            .then_some(item)
    })
}
