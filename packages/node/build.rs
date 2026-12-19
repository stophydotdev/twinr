//! Links the addon for Node and generates the `Browser` and `Os` string enums from the folders and
//! `os.json` keys in `profiles/`, so the TypeScript types list exactly what twinr bundles.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

fn catalog() -> Result<(BTreeSet<String>, BTreeSet<String>), Box<dyn Error>> {
    let names = |key: &str| -> Result<BTreeSet<String>, std::env::VarError> {
        Ok(std::env::var(key)?.split(',').map(str::to_owned).collect())
    };
    Ok((names("DEP_TWINR_BROWSERS")?, names("DEP_TWINR_SYSTEMS")?))
}

fn main() -> Result<(), Box<dyn Error>> {
    napi_build::setup();
    let (browsers, systems) = catalog()?;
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
            "    /// `{key}` in `profiles/`.\n    #[napi(value = {key:?})]\n    {},",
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
    key.split('-')
        .map(|part| {
            let mut chars = part.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_ascii_uppercase().to_string() + chars.as_str()
            })
        })
        .collect()
}
