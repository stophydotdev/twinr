//! Fetches the BoringSSL source boring-sys 5.6.1 ships, from its crates.io archive, once per
//! `OUT_DIR`. The archive's SHA-256 is checked before anything in it is used, on every build: it
//! is the checksum a `Cargo.lock` pins for `boring-sys 5.6.1` from crates.io. Offline, point
//! `BORING_BSSL_SOURCE_PATH` at a patched tree instead, as upstream boring-sys allows.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::run_command;

const ARCHIVE_URL: &str = "https://static.crates.io/crates/boring-sys/boring-sys-5.6.1.crate";
const ARCHIVE_SHA256: &str = "c3be6e18ffdb4eb2bed4ecafb8cea7bdce3eae02350814035ba62c560ddb959f";
const TREE: &str = "boring-sys-5.6.1/deps/boringssl";

/// The unpatched BoringSSL tree, unpacked afresh into `OUT_DIR` from the archive, which is
/// downloaded unless an earlier build left it there. The archive's hash is checked every time.
pub(crate) fn pinned_source(config: &Config) -> io::Result<PathBuf> {
    let root = config.out_dir.join("pinned-boringssl");
    let archive = config.out_dir.join("boring-sys-5.6.1.crate");
    let bytes = match fs::read(&archive) {
        Ok(bytes) if sha256(&bytes) == ARCHIVE_SHA256 => bytes,
        _ => download(&archive)?,
    };
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root)?;
    let mut entries = tar::Archive::new(flate2::read::GzDecoder::new(bytes.as_slice()));
    for entry in entries.entries()? {
        let mut entry = entry?;
        if entry.path()?.starts_with(TREE) {
            entry.unpack_in(&root)?;
        }
    }
    Ok(root.join(TREE))
}

fn download(archive: &Path) -> io::Result<Vec<u8>> {
    println!("cargo:warning=fetching the BoringSSL source from {ARCHIVE_URL}");
    run_command(
        Command::new("curl")
            .args(["--fail", "--silent", "--show-error", "--location"])
            .args(["--retry", "3", "--output"])
            .arg(archive)
            .arg(ARCHIVE_URL),
    )?;
    let bytes = fs::read(archive)?;
    let digest = sha256(&bytes);
    if digest != ARCHIVE_SHA256 {
        let _ = fs::remove_file(archive);
        return Err(io::Error::other(format!(
            "{ARCHIVE_URL} has SHA-256 {digest}, not the pinned {ARCHIVE_SHA256}"
        )));
    }
    Ok(bytes)
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
