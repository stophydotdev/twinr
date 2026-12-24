use twinr_tls::hello::kind;
use twinr_tls::{
    Alpn, AlpsCodepoint, AlpsProtocol, CertCompression, CipherSuite, Extension, ExtensionOrder,
    ExtensionType, NamedGroup, Padding, PskMode, SignatureScheme, TlsSpec, TlsVersion,
    TrustAnchorId,
};

use crate::Error;
use crate::tls::{Codepoint, Ech, ExtensionBody, ExtensionView, Hex, TlsCapture};

const PADDING: Codepoint = Codepoint::Value(kind::PADDING);

/// Whether the ClientHello offers a TLS 1.3 session, as only a later visit's does.
pub(super) fn resumes(hello: &TlsCapture) -> bool {
    let mut kinds = hello.extensions.iter().map(|view| view.kind);
    kinds.any(|kind| kind == Codepoint::Value(kind::PRE_SHARED_KEY))
}

pub(super) fn spec(
    golden: &TlsCapture,
    hellos: &[&TlsCapture],
    base: &TlsSpec,
) -> Result<TlsSpec, Error> {
    let listed = |hello: &TlsCapture| -> Vec<Codepoint> {
        let kinds = hello.extensions.iter().map(|view| view.kind);
        kinds
            .filter(|kind| !matches!(*kind, Codepoint::Grease | PADDING))
            .collect()
    };
    let permuted = hellos.iter().any(|hello| listed(hello) != listed(golden));
    let padded = hellos
        .iter()
        .any(|hello| hello.extensions.iter().any(|view| view.kind == PADDING));
    let views = golden
        .extensions
        .iter()
        .filter(|view| !matches!(view.kind, Codepoint::Grease | PADDING));
    let mut extensions = views
        .map(|view| extension(view, base))
        .collect::<Result<Vec<_>, _>>()?;
    if permuted {
        let rank = |extension: &Extension| {
            let mut kinds = base.extensions.iter().map(Extension::kind);
            kinds
                .position(|kind| kind == extension.kind())
                .unwrap_or(usize::MAX)
        };
        extensions.sort_by_key(rank);
    }
    let supported = golden.extensions.iter().find_map(|view| {
        let ExtensionBody::Versions(versions) = &view.body else {
            return None;
        };
        Some(values(versions))
    });
    let versions = supported.unwrap_or_else(|| vec![golden.legacy_version]);
    let version = |wire: Option<&u16>| {
        let known = [
            TlsVersion::Tls10,
            TlsVersion::Tls11,
            TlsVersion::Tls12,
            TlsVersion::Tls13,
        ];
        let found = known
            .into_iter()
            .find(|version| Some(&version.wire()) == wire);
        found.ok_or_else(|| unknown("TLS version", wire.copied().unwrap_or_default()))
    };
    Ok(TlsSpec {
        cipher_suites: values(&golden.cipher_suites)
            .into_iter()
            .map(CipherSuite)
            .collect(),
        min_version: version(versions.iter().min())?,
        max_version: version(versions.iter().max())?,
        grease: golden.cipher_suites.contains(&Codepoint::Grease),
        extension_order: if permuted {
            ExtensionOrder::Permuted
        } else {
            ExtensionOrder::Listed
        },
        padding: if padded {
            Padding::To512
        } else {
            Padding::Never
        },
        resumption: base.resumption,
        extensions,
    })
}

fn extension(view: &ExtensionView, base: &TlsSpec) -> Result<Extension, Error> {
    let Codepoint::Value(type_code) = view.kind else {
        return Err(unknown("extension", 0));
    };
    let extension = match type_code {
        kind::SERVER_NAME => Extension::ServerName,
        kind::EXTENDED_MASTER_SECRET => Extension::ExtendedMasterSecret,
        kind::RENEGOTIATION_INFO => Extension::RenegotiationInfo,
        kind::EC_POINT_FORMATS => Extension::EcPointFormats,
        kind::SESSION_TICKET => Extension::SessionTicket,
        kind::STATUS_REQUEST => Extension::StatusRequest,
        kind::SIGNED_CERTIFICATE_TIMESTAMP => Extension::SignedCertificateTimestamp,
        kind::SUPPORTED_VERSIONS => Extension::SupportedVersions,
        _ => return with_values(type_code, &view.body, base),
    };
    Ok(extension)
}

fn with_values(type_code: u16, body: &ExtensionBody, base: &TlsSpec) -> Result<Extension, Error> {
    let schemes =
        |schemes: &[Codepoint]| values(schemes).into_iter().map(SignatureScheme).collect();
    let extension = match (type_code, body) {
        (kind::SUPPORTED_GROUPS, ExtensionBody::Groups(groups)) => Extension::SupportedGroups {
            groups: values(groups).into_iter().map(NamedGroup).collect(),
        },
        (kind::KEY_SHARE, ExtensionBody::KeyShares(shares)) => {
            let groups: Vec<Codepoint> = shares.iter().map(|share| share.group).collect();
            Extension::KeyShare {
                groups: values(&groups).into_iter().map(NamedGroup).collect(),
            }
        }
        (kind::SIGNATURE_ALGORITHMS, ExtensionBody::Algorithms(sent)) => {
            Extension::SignatureAlgorithms {
                schemes: schemes(sent),
                grease: sent.first() == Some(&Codepoint::Grease),
            }
        }
        (kind::DELEGATED_CREDENTIALS, ExtensionBody::Algorithms(sent)) => {
            Extension::DelegatedCredentials {
                schemes: schemes(sent),
            }
        }
        (kind::COMPRESS_CERTIFICATE, ExtensionBody::Algorithms(sent)) => {
            Extension::CompressCertificate {
                algorithms: compression(sent)?,
            }
        }
        (kind::PSK_KEY_EXCHANGE_MODES, ExtensionBody::Modes(modes)) => {
            Extension::PskKeyExchangeModes {
                modes: psk_modes(modes)?,
            }
        }
        (kind::ALPN, ExtensionBody::Protocols(protocols)) => Extension::Alpn {
            protocols: protocols
                .iter()
                .map(|name| alpn(name))
                .collect::<Result<_, _>>()?,
        },
        (kind::ALPS_OLD | kind::ALPS, ExtensionBody::Protocols(protocols)) => {
            let codepoint = if type_code == kind::ALPS {
                AlpsCodepoint::New
            } else {
                AlpsCodepoint::Old
            };
            let protocols = protocols.iter().map(|name| {
                let protocol = alpn(name)?;
                Ok(AlpsProtocol {
                    protocol,
                    settings: base_alps(base, protocol),
                })
            });
            Extension::ApplicationSettings {
                codepoint,
                protocols: protocols.collect::<Result<_, Error>>()?,
            }
        }
        (kind::TRUST_ANCHORS, ExtensionBody::Data(data)) => Extension::TrustAnchors {
            ids: trust_anchors(data)?,
        },
        (kind::ENCRYPTED_CLIENT_HELLO, ExtensionBody::Ech(Ech::Outer { payload_length, .. })) => {
            ech(base, *payload_length)?
        }
        (kind::RECORD_SIZE_LIMIT, ExtensionBody::Limit(limit)) => {
            Extension::RecordSizeLimit { limit: *limit }
        }
        _ => return Err(unknown("extension", type_code)),
    };
    Ok(extension)
}

/// The GREASE ECH shape: random per connection where the base leaves its length to BoringSSL, as
/// Chrome's, else the captured length, and the base's choice of AEAD, which one capture cannot show.
fn ech(base: &TlsSpec, captured: usize) -> Result<Extension, Error> {
    let shape = base.extensions.iter().find_map(|extension| {
        let Extension::EncryptedClientHello {
            payload_length,
            random_aead,
        } = extension
        else {
            return None;
        };
        Some((payload_length.is_some(), *random_aead))
    });
    let (fixed, random_aead) = shape.unwrap_or_default();
    let payload_length = if fixed {
        let length = u16::try_from(captured);
        Some(length.map_err(|_| unknown("ECH payload length", u16::MAX))?)
    } else {
        None
    };
    Ok(Extension::EncryptedClientHello {
        payload_length,
        random_aead,
    })
}

fn compression(sent: &[Codepoint]) -> Result<Vec<CertCompression>, Error> {
    let known = [
        CertCompression::Zlib,
        CertCompression::Brotli,
        CertCompression::Zstd,
    ];
    let algorithm = |code: u16| {
        let found = known.into_iter().find(|algorithm| algorithm.wire() == code);
        found.ok_or_else(|| unknown("certificate compression", code))
    };
    values(sent).into_iter().map(algorithm).collect()
}

fn psk_modes(modes: &[u8]) -> Result<Vec<PskMode>, Error> {
    let mode = |code: &u8| {
        let known = [PskMode::PskKe, PskMode::PskDheKe];
        let found = known.into_iter().find(|mode| mode.wire() == *code);
        found.ok_or_else(|| unknown("PSK mode", u16::from(*code)))
    };
    modes.iter().map(mode).collect()
}

fn base_alps(base: &TlsSpec, protocol: Alpn) -> Hex {
    let alps = base.extensions.iter().find_map(|extension| {
        let Extension::ApplicationSettings { protocols, .. } = extension else {
            return None;
        };
        protocols.iter().find(|alps| alps.protocol == protocol)
    });
    alps.map_or_else(Hex::default, |alps| alps.settings.clone())
}

fn trust_anchors(data: &Hex) -> Result<Vec<TrustAnchorId>, Error> {
    let malformed = || Error::Profile("trust_anchors does not hold a list of IDs".to_owned());
    let (length, mut list) = data.0.split_first_chunk::<2>().ok_or_else(malformed)?;
    if usize::from(u16::from_be_bytes(*length)) != list.len() {
        return Err(malformed());
    }
    let mut ids = Vec::new();
    while let Some((&size, rest)) = list.split_first() {
        let id = rest
            .get(..usize::from(size))
            .filter(|id| !id.is_empty())
            .ok_or_else(malformed)?;
        ids.push(TrustAnchorId(id.to_vec()));
        list = rest.get(id.len()..).unwrap_or_default();
    }
    Ok(ids)
}

fn alpn(name: &str) -> Result<Alpn, Error> {
    [Alpn::H2, Alpn::Http11]
        .into_iter()
        .find(|protocol| protocol.id() == name.as_bytes())
        .ok_or_else(|| Error::Profile(format!("unknown ALPN protocol {name:?}")))
}

fn values(codepoints: &[Codepoint]) -> Vec<u16> {
    let value = |codepoint: &Codepoint| match codepoint {
        Codepoint::Value(value) => Some(*value),
        Codepoint::Grease => None,
    };
    codepoints.iter().filter_map(value).collect()
}

fn unknown(what: &str, code: u16) -> Error {
    Error::Profile(format!("unknown {what} {}", ExtensionType(code)))
}
