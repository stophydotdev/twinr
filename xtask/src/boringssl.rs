//! `cargo xtask boringssl` checks that the boring-sys twinr builds with, from the
//! `vendor/boring-5.6.1` branch, applies the same legacy Chrome patch as `tls/boringssl/`, so the
//! patch reviewed here is the one compiled.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::Problems;

const PATCH: &str = "tls/boringssl/legacy-chrome-client-hello.patch";
const BUILT: &str = "patches/twinr-legacy-chrome-client-hello.patch";

pub(crate) fn check() -> Result<(), Problems> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let built = boring_sys_dir(&root)?.join(BUILT);
    let ours = fs::read(root.join(PATCH)).map_err(|error| problem(PATCH, &error))?;
    let theirs = fs::read(&built).map_err(|error| problem(&built.display().to_string(), &error))?;
    if ours == theirs {
        Ok(())
    } else {
        Err(vec![format!(
            "{PATCH} differs from {}, the patch boring-sys builds with: update the vendor/boring-5.6.1 branch and the rev in Cargo.toml",
            built.display()
        )])
    }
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

fn problem(what: &str, error: &dyn std::fmt::Display) -> Problems {
    vec![format!("{what}: {error}")]
}
