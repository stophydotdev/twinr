//! A list BoringSSL refuses stays at its default, for the self-check to report.

use crate::tls::anchors;
use crate::tls::codepoint::{
    CipherSuite, ExtensionType, NamedGroup, SignatureScheme, TrustAnchorId,
};
use crate::tls::error::{Error, Invalid};
use crate::tls::ffi::{Context, cipher_name};
use crate::tls::gap::Gap;
use crate::tls::hello::kind;
use crate::tls::protocol::Alpn;
use crate::tls::spec::{Extension, ExtensionOrder, TlsSpec};

/// Group names `SSL_CTX_set1_curves_list` accepts, from `kNamedGroups` in `ssl/ssl_key_share.cc`.
const GROUP_NAMES: [(u16, &str); 6] = [
    (0x0017, "P-256"),
    (0x0018, "P-384"),
    (0x0019, "P-521"),
    (0x001d, "X25519"),
    (0x11ec, "X25519MLKEM768"),
    (0x0202, "MLKEM1024"),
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

pub(crate) fn configure(context: &mut Context, spec: &TlsSpec) -> Result<Vec<Gap>, Error> {
    validate(spec)?;
    context.set_grease(spec.grease);
    context.set_versions(spec.min_version.wire(), spec.max_version.wire())?;
    context.set_permute_extensions(spec.extension_order == ExtensionOrder::Permuted);
    if !spec.extensions.contains(&Extension::SessionTicket) {
        context.disable_tickets();
    }
    let mut gaps = cipher_suites(context, &spec.cipher_suites);
    for extension in &spec.extensions {
        gaps.extend(extension_settings(context, extension)?);
    }
    Ok(gaps)
}

/// Sets the suites below TLS 1.3; each connection orders those of TLS 1.3 itself.
fn cipher_suites(context: &mut Context, suites: &[CipherSuite]) -> Vec<Gap> {
    let mut gaps = Vec::new();
    let mut below_tls13 = Vec::new();
    for suite in suites {
        match cipher_name(suite.0) {
            Some(_) if is_tls13(*suite) => {}
            Some(name) => below_tls13.push(name),
            None => gaps.push(Gap::CipherSuite(*suite)),
        }
    }
    if !below_tls13.is_empty() {
        context.set_ciphers(&below_tls13.join(":")).ok();
    }
    gaps
}

fn extension_settings(context: &mut Context, extension: &Extension) -> Result<Vec<Gap>, Error> {
    match extension {
        Extension::SupportedGroups { groups } => return Ok(curves(context, groups)),
        Extension::SignatureAlgorithms { schemes, .. } => {
            return Ok(verify_algorithms(context, schemes));
        }
        Extension::CompressCertificate { algorithms } => {
            for algorithm in algorithms {
                context.add_decompressor(*algorithm)?;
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
            context.set_alpn(&wire)?;
        }
        Extension::StatusRequest => context.enable_ocsp_stapling(),
        Extension::SignedCertificateTimestamp => context.enable_signed_cert_timestamps(),
        Extension::TrustAnchors { ids } => anchors::install(context, ids),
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
        | Extension::DelegatedCredentials { .. } => {}
    }
    Ok(Vec::new())
}

fn curves(context: &mut Context, groups: &[NamedGroup]) -> Vec<Gap> {
    let name = |group: &NamedGroup| GROUP_NAMES.iter().find(|(id, _)| *id == group.0);
    let unknown = |group: &&NamedGroup| name(group).is_none() && !is_ffdhe(**group);
    let names: Vec<&str> = groups
        .iter()
        .filter_map(name)
        .map(|(_, name)| *name)
        .collect();
    if !names.is_empty() {
        context.set_groups(&names.join(":")).ok();
    }
    groups
        .iter()
        .filter(unknown)
        .map(|group| Gap::Group(*group))
        .collect()
}

fn verify_algorithms(context: &mut Context, schemes: &[SignatureScheme]) -> Vec<Gap> {
    let (known, unknown): (Vec<&SignatureScheme>, Vec<_>) =
        (schemes.iter()).partition(|scheme| context.knows_scheme(scheme.0));
    let known: Vec<u16> = known.into_iter().map(|scheme| scheme.0).collect();
    context.set_schemes(&known).ok();
    unknown
        .into_iter()
        .map(|scheme| Gap::SignatureScheme(*scheme))
        .collect()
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
        | Extension::SignatureAlgorithms { .. }
        | Extension::SignedCertificateTimestamp
        | Extension::KeyShare { .. }
        | Extension::PskKeyExchangeModes { .. }
        | Extension::SupportedVersions
        | Extension::EncryptedClientHello { .. }
        | Extension::RecordSizeLimit { .. }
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
