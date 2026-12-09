use std::path::Path;
use std::{env, fs};

use boring::ssl::SslConnectorBuilder;
use boring::x509::X509;
use boring::x509::store::X509StoreBuilder;

use crate::error::Error;

/// `X509_CERT_FILE` in BoringSSL's `crypto/x509/x509_def.cc`, read when `SSL_CERT_FILE` is unset.
const DEFAULT_CERT_FILE: &str = "/etc/ssl/cert.pem";

/// `X509_CERT_DIR` in BoringSSL's `crypto/x509/x509_def.cc`, read when `SSL_CERT_DIR` is unset.
const DEFAULT_CERT_DIR: &str = "/etc/ssl/certs";

/// The certificates a connector trusts as roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Roots {
    /// BoringSSL's default verify paths: the file in `SSL_CERT_FILE`, else `/etc/ssl/cert.pem`,
    /// and the hashed certificates in each directory of `SSL_CERT_DIR`, else `/etc/ssl/certs`.
    System,
    /// Only the certificates in this PEM bundle.
    Pem(Vec<u8>),
}

impl Roots {
    /// Installs these roots in `builder`, which already holds BoringSSL's default verify paths,
    /// or refuses them when they cannot hold a single certificate.
    pub(crate) fn install(&self, builder: &mut SslConnectorBuilder) -> Result<(), Error> {
        let pem = match self {
            Self::System if system_file_holds_a_root() || system_dirs_hold_a_root() => {
                return Ok(());
            }
            Self::System => return Err(Error::NoRoots),
            Self::Pem(pem) => pem,
        };
        let certificates = X509::stack_from_pem(pem)?;
        if certificates.is_empty() {
            return Err(Error::NoRoots);
        }
        let mut store = X509StoreBuilder::new()?;
        for certificate in certificates {
            store.add_cert(certificate)?;
        }
        builder.set_cert_store(store.build());
        Ok(())
    }
}

fn system_file_holds_a_root() -> bool {
    let file = env::var_os("SSL_CERT_FILE").unwrap_or_else(|| DEFAULT_CERT_FILE.into());
    let begin = b"-----BEGIN CERTIFICATE-----";
    fs::read(file).is_ok_and(|pem| pem.windows(begin.len()).any(|window| window == begin))
}

fn system_dirs_hold_a_root() -> bool {
    let dirs = env::var("SSL_CERT_DIR").unwrap_or_else(|_| DEFAULT_CERT_DIR.to_owned());
    dirs.split(':')
        .any(|dir| holds_hashed_certificate(Path::new(dir)))
}

/// Whether `dir` holds a readable file named the way BoringSSL's hash lookup asks for a
/// certificate: eight hex digits of the subject hash, a dot and a sequence number.
fn holds_hashed_certificate(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let hashed = name
            .to_str()
            .and_then(|name| name.split_once('.'))
            .is_some_and(|(hash, sequence)| {
                hash.len() == 8
                    && hash.bytes().all(|digit| digit.is_ascii_hexdigit())
                    && !sequence.is_empty()
                    && sequence.bytes().all(|digit| digit.is_ascii_digit())
            });
        hashed && fs::metadata(entry.path()).is_ok_and(|metadata| metadata.is_file())
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::holds_hashed_certificate;

    #[test]
    fn only_a_hashed_certificate_file_counts_as_a_system_root() {
        let dir = std::env::temp_dir().join(format!("twinr-roots-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert!(!holds_hashed_certificate(&dir));
        fs::write(dir.join("README"), "not a root").unwrap();
        fs::create_dir(dir.join("0123abcd.0")).unwrap();
        assert!(!holds_hashed_certificate(&dir));
        fs::write(dir.join("89abcdef.1"), "a root").unwrap();
        assert!(holds_hashed_certificate(&dir));
        assert!(!holds_hashed_certificate(&dir.join("missing")));
        fs::remove_dir_all(dir).unwrap();
    }
}
