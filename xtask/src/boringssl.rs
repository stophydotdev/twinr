//! `cargo xtask boringssl` writes the BoringSSL source `.cargo/config.toml` points boring-sys
//! at: the tree boring-sys ships, from the crate whose checksum `Cargo.lock` pins, with its own
//! post-quantum patch and then twinr's applied, in order.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::Problems;

const TREE: &str = "target/boringssl";
const PATCHES: [&str; 4] = [
    "tls/boringssl/legacy-chrome-client-hello.patch",
    "tls/boringssl/firefox-client-hello-api.patch",
    "tls/boringssl/firefox-client-hello-extensions.patch",
    "tls/boringssl/firefox-delegated-credentials.patch",
];
const STAMP: &str = ".twinr-patched";
/// Every workspace that builds boring-sys from the tree, each with its own target directory and
/// so its own build of the old tree to drop; boring-sys rebuilds only when its environment changes.
const WORKSPACES: [&str; 2] = ["Cargo.toml", "fuzz/Cargo.toml"];

pub(crate) fn prepare() -> Result<(), Problems> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let boring_sys = boring_sys_dir(&root)?;
    let patches = PATCHES.map(|patch| root.join(patch));
    let mut stamp = boring_sys.display().to_string().into_bytes();
    for (name, patch) in PATCHES.iter().zip(&patches) {
        stamp.extend(fs::read(patch).map_err(|error| problem(name, &error))?);
    }
    let tree = root.join(TREE);
    if fs::read(tree.join(STAMP)).is_ok_and(|done| done == stamp) {
        return Ok(());
    }
    if tree.exists() {
        fs::remove_dir_all(&tree).map_err(|error| problem(TREE, &error))?;
    }
    copy(&boring_sys.join("deps/boringssl"), &tree).map_err(|error| problem(TREE, &error))?;
    let pq = boring_sys.join("patches/boring-pq.patch");
    git(&tree, &["init", "--quiet"])?;
    for applied in std::iter::once(&pq).chain(&patches) {
        git(&tree, &[OsStr::new("apply"), applied.as_os_str()])?;
    }
    for manifest in WORKSPACES {
        let cleaned = Command::new("cargo")
            .args([
                "clean",
                "--quiet",
                "--package",
                "boring-sys",
                "--manifest-path",
            ])
            .arg(manifest)
            .current_dir(&root)
            .status();
        if !cleaned.is_ok_and(|status| status.success()) {
            return Err(vec![format!(
                "cargo clean --package boring-sys --manifest-path {manifest} failed"
            )]);
        }
    }
    fs::write(tree.join(STAMP), stamp).map_err(|error| problem(STAMP, &error))
}

fn boring_sys_dir(root: &Path) -> Result<PathBuf, Problems> {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(root)
        .output()
        .map_err(|error| problem("cargo metadata", &error))?;
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| problem("cargo metadata", &error))?;
    let text = |package: &serde_json::Value, name| package.get(name)?.as_str().map(str::to_owned);
    let packages = metadata
        .get("packages")
        .and_then(serde_json::Value::as_array);
    packages
        .into_iter()
        .flatten()
        .filter(|package| text(package, "name").as_deref() == Some("boring-sys"))
        .find_map(|package| {
            Some(
                PathBuf::from(text(package, "manifest_path")?)
                    .parent()?
                    .to_path_buf(),
            )
        })
        .ok_or_else(|| vec!["cargo metadata lists no boring-sys".to_owned()])
}

fn copy(from: &Path, to: &Path) -> std::io::Result<()> {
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

fn git<S: AsRef<OsStr>>(tree: &Path, args: &[S]) -> Result<(), Problems> {
    let status = Command::new("git")
        .args(args)
        .current_dir(tree)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .status()
        .map_err(|error| problem("git", &error))?;
    if status.success() {
        Ok(())
    } else {
        Err(vec![format!(
            "git {:?} failed in {TREE}",
            args.first().map(AsRef::as_ref)
        )])
    }
}

fn problem(what: &str, error: &dyn std::fmt::Display) -> Problems {
    vec![format!("{what}: {error}")]
}
