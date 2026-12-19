//! `cargo xtask boringssl` checks that the boring-sys twinr builds with, from the
//! `vendor/boring-5.6.1` branch, applies exactly the patches in `crates/twinr-tls/boringssl/`, in order, so
//! the patches reviewed here are the ones compiled. The branch keeps each as `twinr-<name>` in
//! `boring-sys/patches/` and lists them in `patches/twinr.series`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::Problems;

/// The patches boring-sys applies after its own, in order.
const PATCHES: [&str; 5] = [
    "legacy-chrome-client-hello.patch",
    "firefox-client-hello-api.patch",
    "firefox-client-hello-extensions.patch",
    "firefox-delegated-credentials.patch",
    "safari-client-hello.patch",
];

pub(crate) fn check() -> Result<(), Problems> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let fork = boring_sys_dir(&root)?.join("patches");
    let read = |path: PathBuf| {
        fs::read(&path).map_err(|error| problem(&path.display().to_string(), &error))
    };
    let series = String::from_utf8_lossy(&read(fork.join("twinr.series"))?).into_owned();
    let listed: Vec<&str> = series
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let expected: Vec<String> = PATCHES
        .iter()
        .map(|patch| format!("twinr-{patch}"))
        .collect();
    if listed != expected {
        return Err(vec![format!(
            "boring-sys applies {listed:?}, but crates/twinr-tls/boringssl lists {expected:?}: update the vendor/boring-5.6.1 branch and the rev in Cargo.toml"
        )]);
    }
    let mut problems = Vec::new();
    for (patch, built) in PATCHES.iter().zip(&expected) {
        if read(root.join("crates/twinr-tls/boringssl").join(patch))? != read(fork.join(built))? {
            problems.push(format!(
                "crates/twinr-tls/boringssl/{patch} differs from the {built} boring-sys builds with: update the vendor/boring-5.6.1 branch and the rev in Cargo.toml"
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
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
