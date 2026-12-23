//! The BoringSSL source, unpacked from the `boring-sys 5.6.1` archive on crates.io and patched.
//! The archive's SHA-256 is checked on every build, before anything in it is used: it is the
//! checksum a `Cargo.lock` pins for that crate.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::patch;

const ARCHIVE_URL: &str = "https://static.crates.io/crates/boring-sys/boring-sys-5.6.1.crate";
const ARCHIVE_SHA256: &str = "c3be6e18ffdb4eb2bed4ecafb8cea7bdce3eae02350814035ba62c560ddb959f";
const TREE: &str = "boring-sys-5.6.1/deps/boringssl";

/// The patches twinr puts on that tree, in order.
const PATCHES: [&str; 4] = [
    "firefox-client-hello-api.patch",
    "firefox-client-hello-extensions.patch",
    "firefox-delegated-credentials.patch",
    "safari-client-hello.patch",
];

/// A fresh patched tree in `out`, from `BORING_BSSL_SOURCE_PATH` when set, else the archive.
pub(crate) fn patched(manifest: &Path, out: &Path) -> io::Result<PathBuf> {
    let root = out.join("source");
    if root.exists() {
        fs::remove_dir_all(&root)?;
    }
    let tree = root.join(TREE);
    if let Some(local) = crate::variable("BORING_BSSL_SOURCE_PATH")? {
        copy(&local, &tree)?;
    } else {
        unpack(&archive(out)?, &root)?;
    }
    for name in PATCHES {
        patch::apply(&tree, &manifest.join("patches").join(name))?;
    }
    Ok(tree)
}

/// The archive, downloaded into `out` unless an earlier build left it there.
fn archive(out: &Path) -> io::Result<Vec<u8>> {
    let path = out.join("boringssl.crate");
    if let Ok(bytes) = fs::read(&path)
        && is_pinned(&bytes)
    {
        return Ok(bytes);
    }
    let ran = Command::new("curl")
        .args(["--fail", "--silent", "--show-error", "--location"])
        .args(["--retry", "3", ARCHIVE_URL, "--output"])
        .arg(&path)
        .output()
        .map_err(|error| io::Error::other(format!("curl: {error}")))?;
    if !ran.status.success() {
        let reason = String::from_utf8_lossy(&ran.stderr).into_owned();
        return Err(io::Error::other(format!("{ARCHIVE_URL}: {reason}")));
    }
    let bytes = fs::read(&path)?;
    if is_pinned(&bytes) {
        Ok(bytes)
    } else {
        let reason = format!("{ARCHIVE_URL} does not match its pinned SHA-256");
        Err(io::Error::other(reason))
    }
}

fn is_pinned(archive: &[u8]) -> bool {
    format!("{:x}", Sha256::digest(archive)) == ARCHIVE_SHA256
}

fn unpack(archive: &[u8], root: &Path) -> io::Result<()> {
    fs::create_dir_all(root)?;
    let mut entries = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    for entry in entries.entries()? {
        let mut entry = entry?;
        if entry.path()?.starts_with(TREE) {
            entry.unpack_in(root)?;
        }
    }
    Ok(())
}

fn copy(from: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}
