//! Links the addon for Node and generates the `Browser` and `Os` string enums from the folders and
//! `os.json` keys in `profiles/`, so the TypeScript types list exactly what twinr bundles.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    napi_build::setup();
    let root = Path::new(&std::env::var("CARGO_MANIFEST_DIR")?).join("../../profiles");
    println!("cargo::rerun-if-changed={}", root.display());
    let mut browsers = BTreeSet::new();
    let mut systems = BTreeSet::new();
    for entry in fs::read_dir(&root)? {
        let directory = entry?.path();
        let Some(browser) = directory.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if directory.is_dir() {
            let os_values = fs::read_to_string(directory.join("os.json"))?;
            let named: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(&os_values)?;
            systems.extend(named.into_iter().map(|(os, _)| os));
            systems.extend(per_version_systems(&directory)?);
            browsers.insert(browser.to_owned());
        }
    }
    let mut code = String::new();
    write_enum(
        &mut code,
        "Browser",
        "A browser twinr bundles profiles for",
        &browsers,
    )?;
    let os_doc = "An operating system whose values twinr captured from the real browser";
    write_enum(&mut code, "Os", os_doc, &systems)?;
    let out = PathBuf::from(std::env::var("OUT_DIR")?).join("kinds.rs");
    fs::write(out, code)?;
    Ok(())
}

fn write_enum(
    code: &mut String,
    name: &str,
    doc: &str,
    keys: &BTreeSet<String>,
) -> Result<(), std::fmt::Error> {
    writeln!(code, "/// {doc}.\n#[napi(string_enum = \"lowercase\")]")?;
    writeln!(code, "#[derive(Clone, Copy, Debug)]\npub enum {name} {{")?;
    for key in keys {
        writeln!(
            code,
            "    /// `{key}` in `profiles/`.\n    {},",
            variant(key)
        )?;
    }
    writeln!(code, "}}\n\nimpl From<{name}> for twinr::{name} {{")?;
    writeln!(
        code,
        "    fn from(value: {name}) -> Self {{\n        match value {{"
    )?;
    for key in keys {
        let variant = variant(key);
        writeln!(code, "            {name}::{variant} => Self::{variant},")?;
    }
    writeln!(code, "        }}\n    }}\n}}\n")
}

/// The Rust name of `key`, as the core crate's build names it.
fn variant(key: &str) -> String {
    if key == "macos" {
        return "MacOs".to_owned();
    }
    let mut chars = key.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_ascii_uppercase().to_string() + chars.as_str()
    })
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
