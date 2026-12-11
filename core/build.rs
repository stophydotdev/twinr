//! Bundles `profiles/<browser>/<major>.json` and each browser's `os.json` into the crate and
//! generates the `Browser` and `Os` enums from what is there.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

type BuildResult<T> = Result<T, Box<dyn Error>>;

struct Profiles {
    majors: Vec<(u16, String)>,
    os_values: String,
}

fn main() -> BuildResult<()> {
    let root = Path::new(&std::env::var("CARGO_MANIFEST_DIR")?).join("../profiles");
    println!("cargo::rerun-if-changed={}", root.display());
    let mut browsers = BTreeMap::new();
    let mut systems = BTreeSet::new();
    for entry in fs::read_dir(&root)? {
        let directory = entry?.path();
        let browser = directory.file_name().and_then(|name| name.to_str());
        if let (true, Some(browser)) = (directory.is_dir(), browser) {
            let profiles = read_browser(&directory, &mut systems)?;
            browsers.insert(browser.to_owned(), profiles);
        }
    }
    let out = PathBuf::from(std::env::var("OUT_DIR")?).join("catalog.rs");
    fs::write(out, generate(&browsers, &systems)?)?;
    Ok(())
}

fn read_browser(directory: &Path, systems: &mut BTreeSet<String>) -> BuildResult<Profiles> {
    let os_values = directory.join("os.json");
    let named: BTreeMap<String, serde_json::Value> =
        serde_json::from_str(&fs::read_to_string(&os_values)?)?;
    systems.extend(named.into_keys());
    let mut majors = Vec::new();
    for file in fs::read_dir(directory)? {
        let path = file?.path();
        let is_json = path
            .extension()
            .is_some_and(|extension| extension == "json");
        let major = path
            .file_stem()
            .and_then(|stem| stem.to_str()?.parse().ok());
        if let (true, Some(major)) = (is_json, major) {
            majors.push((major, path.display().to_string()));
        }
    }
    majors.sort();
    let os_values = os_values.display().to_string();
    Ok(Profiles { majors, os_values })
}

fn generate(
    browsers: &BTreeMap<String, Profiles>,
    systems: &BTreeSet<String>,
) -> BuildResult<String> {
    let mut code = String::new();
    let browser_doc = "A browser twinr has profiles for";
    write_enum(&mut code, "Browser", browser_doc, browsers.keys())?;
    let os_doc = "An operating system whose values twinr captured from the real browser";
    write_enum(&mut code, "Os", os_doc, systems.iter())?;
    code.push_str("const PROFILES: &[(Browser, u16, &str)] = &[\n");
    for (browser, profiles) in browsers {
        let variant = variant(browser);
        for (major, path) in &profiles.majors {
            writeln!(
                code,
                "    (Browser::{variant}, {major}, include_str!({path:?})),"
            )?;
        }
    }
    code.push_str("];\n\nconst OS_VALUES: &[(Browser, &str)] = &[\n");
    for (browser, profiles) in browsers {
        let (variant, path) = (variant(browser), &profiles.os_values);
        writeln!(code, "    (Browser::{variant}, include_str!({path:?})),")?;
    }
    code.push_str("];\n");
    Ok(code)
}

fn write_enum<'a>(
    code: &mut String,
    name: &str,
    doc: &str,
    keys: impl Iterator<Item = &'a String> + Clone,
) -> BuildResult<()> {
    let derives = "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]";
    writeln!(code, "/// {doc}.\n{derives}\npub enum {name} {{")?;
    for key in keys.clone() {
        writeln!(
            code,
            "    /// `{key}` in `profiles/`.\n    {},",
            variant(key)
        )?;
    }
    writeln!(code, "}}\n\nimpl {name} {{")?;
    writeln!(
        code,
        "    /// Every value, in order.\n    pub const ALL: &[Self] = &["
    )?;
    for key in keys.clone() {
        writeln!(code, "        Self::{},", variant(key))?;
    }
    writeln!(
        code,
        "    ];\n\n    /// Its name in `profiles/`.\n    #[must_use]"
    )?;
    writeln!(
        code,
        "    pub const fn key(self) -> &'static str {{\n        match self {{"
    )?;
    for key in keys {
        writeln!(code, "            Self::{} => {key:?},", variant(key))?;
    }
    writeln!(code, "        }}\n    }}\n}}\n")?;
    Ok(())
}

fn variant(key: &str) -> String {
    let mut chars = key.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_ascii_uppercase().to_string() + chars.as_str()
    })
}
