//! Writes `python/twinr/_catalog.py`: the `Browser` and `Os` literal types, from the same
//! `profiles/` the core crate bundles, so a type checker rejects a browser or OS twinr lacks.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn main() -> Result<(), Box<dyn Error>> {
    let manifest = std::env::var("CARGO_MANIFEST_DIR")?;
    let profiles = Path::new(&manifest).join("../../profiles");
    println!("cargo::rerun-if-changed={}", profiles.display());
    let mut browsers = BTreeSet::new();
    let mut systems = BTreeSet::new();
    for entry in fs::read_dir(&profiles)? {
        let directory = entry?.path();
        let Some(browser) = directory.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if directory.is_dir() {
            browsers.insert(browser.to_owned());
            let os_values = fs::read_to_string(directory.join("os.json"))?;
            let named: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(&os_values)?;
            systems.extend(named.into_iter().map(|(os, _)| os));
            systems.extend(per_version_systems(&directory)?);
        }
    }
    let mut module = String::from(
        "\"\"\"The browsers and operating systems twinr bundles, written by build.rs from profiles/.\"\"\"\n\n",
    );
    module.push_str("from typing import Literal\n\n");
    writeln!(module, "Browser = Literal[{}]", quoted(&browsers))?;
    writeln!(module, "Os = Literal[{}]", quoted(&systems))?;
    let target = Path::new(&manifest).join("python/twinr/_catalog.py");
    if fs::read_to_string(&target).ok().as_deref() != Some(module.as_str()) {
        fs::write(target, module)?;
    }
    Ok(())
}

fn quoted(keys: &BTreeSet<String>) -> String {
    let quoted: Vec<String> = keys.iter().map(|key| format!("{key:?}")).collect();
    quoted.join(", ")
}

/// The operating systems of the `<major>.<os>.json` files in a browser's folder, whose values only
/// some versions have.
fn per_version_systems(directory: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    let mut systems = Vec::new();
    for file in fs::read_dir(directory)? {
        let name = file?.file_name().to_string_lossy().into_owned();
        let Some((major, os)) = name
            .strip_suffix(".json")
            .and_then(|stem| stem.split_once('.'))
        else {
            continue;
        };
        let is_os = os != "capture" && os.bytes().all(|byte| byte.is_ascii_lowercase());
        if is_os && major.parse::<u16>().is_ok() {
            systems.push(os.to_owned());
        }
    }
    Ok(systems)
}
