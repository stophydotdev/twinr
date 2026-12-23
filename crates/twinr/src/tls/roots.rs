mod chrome;

use std::path::Path;
use std::{env, fs};

use boring::ssl::SslContextBuilder;
use boring::x509::X509;
use boring::x509::store::X509StoreBuilder;

pub use chrome::warm_roots;

use crate::tls::error::Error;

/// `X509_CERT_FILE` in BoringSSL's `crypto/x509/x509_def.cc`, read when `SSL_CERT_FILE` is unset.
const DEFAULT_CERT_FILE: &str = "/etc/ssl/cert.pem";

/// `X509_CERT_DIR` in BoringSSL's `crypto/x509/x509_def.cc`, read when `SSL_CERT_DIR` is unset.
const DEFAULT_CERT_DIR: &str = "/etc/ssl/certs";

/// Whether BoringSSL's default paths are where this OS keeps its roots. On Windows they do not
/// exist, and macOS keeps its roots in the keychain: its `/etc/ssl/cert.pem` lacks some.
const DEFAULT_PATHS_HOLD_THE_OS_ROOTS: bool = cfg!(not(any(windows, target_vendor = "apple")));

/// The certificates a connector trusts as roots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Roots {
    /// The Chrome Root Store twinr bundles, which Chrome itself verifies with on every OS, so
    /// a session trusts the same roots wherever it runs and whatever the machine has installed.
    #[default]
    Chrome,
    /// BoringSSL's default verify paths: the file in `SSL_CERT_FILE` and the hashed certificates
    /// in each directory of `SSL_CERT_DIR`. On Linux and the BSDs, unset variables fall back to
    /// `/etc/ssl/cert.pem` and `/etc/ssl/certs`. On Windows and macOS twinr does not read the
    /// OS's store, so one of the variables must name a PEM bundle or a hashed directory, else
    /// building a connector fails with [`Error::NoRoots`].
    System,
    /// Only the certificates in this PEM bundle.
    Pem(Vec<u8>),
}

impl Roots {
    pub(crate) fn install(&self, builder: &mut SslContextBuilder) -> Result<(), Error> {
        let pem = match self {
            Self::Chrome => {
                builder.set_cert_store_ref(chrome::store().ok_or(Error::NoRoots)?);
                return Ok(());
            }
            Self::System if system_file_holds_a_root() || system_dirs_hold_a_root() => {
                builder.set_default_verify_paths()?;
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
    let default = DEFAULT_PATHS_HOLD_THE_OS_ROOTS.then(|| DEFAULT_CERT_FILE.into());
    let Some(file) = env::var_os("SSL_CERT_FILE").or(default) else {
        return false;
    };
    let begin = b"-----BEGIN CERTIFICATE-----";
    fs::read(file).is_ok_and(|pem| pem.windows(begin.len()).any(|window| window == begin))
}

fn system_dirs_hold_a_root() -> bool {
    let default = DEFAULT_PATHS_HOLD_THE_OS_ROOTS.then(|| DEFAULT_CERT_DIR.to_owned());
    let Some(dirs) = env::var("SSL_CERT_DIR").ok().or(default) else {
        return false;
    };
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
mod tests;
