//! Bundles `profiles/<browser>/<major>.json`, each browser's `os.json`, each `<major>.<os>.json` and
//! each `<major>.page.json`, which holds until a later version has one, into the crate, and generates the `Browser` and `Os` enums and which
//! operating systems each version has from what is there. It hands the browser and OS names to the
//! Node and Python packages' build scripts as `DEP_TWINR_BROWSERS` and `DEP_TWINR_SYSTEMS`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

type BuildResult<T> = Result<T, Box<dyn Error>>;

struct Profiles {
    majors: Vec<(u16, String)>,
    pages: BTreeMap<u16, String>,
    every_version: Vec<String>,
    os_values: String,
    per_version: BTreeMap<(u16, String), String>,
}

fn main() -> BuildResult<()> {
    let root = Path::new(&std::env::var("CARGO_MANIFEST_DIR")?).join("profiles");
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
    let browser_names: Vec<&str> = browsers.keys().map(String::as_str).collect();
    let system_names: Vec<&str> = systems.iter().map(String::as_str).collect();
    println!("cargo::metadata=browsers={}", browser_names.join(","));
    println!("cargo::metadata=systems={}", system_names.join(","));
    let out = PathBuf::from(std::env::var("OUT_DIR")?).join("catalog.rs");
    fs::write(out, generate(&browsers, &systems)?)?;
    Ok(())
}

impl Profiles {
    fn os_rows(&self) -> impl Iterator<Item = (u16, &str, &str)> {
        self.majors.iter().flat_map(move |&(major, _)| {
            let every = self.every_version.iter();
            let every = every.map(move |os| (major, os.as_str(), self.os_values.as_str()));
            let range = (major, String::new())..(major + 1, String::new());
            let own = self.per_version.range(range);
            every.chain(own.map(move |((_, os), path)| (major, os.as_str(), path.as_str())))
        })
    }
}

fn read_browser(directory: &Path, systems: &mut BTreeSet<String>) -> BuildResult<Profiles> {
    let os_values = directory.join("os.json");
    let named: BTreeMap<String, serde_json::Value> =
        serde_json::from_str(&fs::read_to_string(&os_values)?)?;
    let every_version: Vec<String> = named.into_keys().collect();
    let (mut majors, mut pages) = (Vec::new(), BTreeMap::new());
    let mut per_version = BTreeMap::new();
    for file in fs::read_dir(directory)? {
        let path = file?.path();
        let shown = path.display().to_string();
        match profile_name(&path) {
            Some((major, os)) if os.is_empty() => majors.push((major, shown)),
            Some((major, kind)) if kind == "page" => drop(pages.insert(major, shown)),
            Some((major, os)) if is_os(&os) => drop(per_version.insert((major, os), shown)),
            _ => {}
        }
    }
    majors.sort();
    let misplaced = per_version.keys().find(|(major, os)| {
        every_version.contains(os) || !majors.iter().any(|(listed, _)| listed == major)
    });
    if let Some((major, os)) = misplaced {
        let problem = "os.json holds that OS or the version has no profile";
        return Err(format!("{major}.{os}.json: {problem}").into());
    }
    systems.extend(every_version.iter().cloned());
    systems.extend(per_version.keys().map(|(_, os)| os.clone()));
    let os_values = os_values.display().to_string();
    Ok(Profiles {
        majors,
        pages,
        every_version,
        os_values,
        per_version,
    })
}

fn profile_name(path: &Path) -> Option<(u16, String)> {
    let stem = path.file_name()?.to_str()?.strip_suffix(".json")?;
    let (major, os) = stem.split_once('.').unwrap_or((stem, ""));
    Some((major.parse().ok()?, os.to_owned()))
}

fn is_os(name: &str) -> bool {
    name != "capture" && name.bytes().all(|byte| byte.is_ascii_lowercase())
}

fn generate(
    browsers: &BTreeMap<String, Profiles>,
    systems: &BTreeSet<String>,
) -> BuildResult<String> {
    let mut code = String::new();
    let browser_doc = "A browser twinr has profiles for";
    write_enum(&mut code, "Browser", browser_doc, browsers.keys())?;
    let os_doc = "An operating system some bundled version was captured on; `Browser::versions_for` lists which";
    write_enum(&mut code, "Os", os_doc, systems.iter())?;
    code.push_str("const PROFILES: &[(Browser, u16, &str, Option<&str>)] = &[\n");
    for (browser, profiles) in browsers {
        let variant = variant(browser);
        for (major, path) in &profiles.majors {
            let page = profiles.pages.range(..=major).next_back();
            let page = page.map_or_else(
                || "None".to_owned(),
                |(_, page)| format!("Some(include_str!({page:?}))"),
            );
            writeln!(
                code,
                "    (Browser::{variant}, {major}, include_str!({path:?}), {page}),"
            )?;
        }
    }
    code.push_str("];\n\nconst OS_VALUES: &[(Browser, Os, u16, &str)] = &[\n");
    for (browser, profiles) in browsers {
        let browser = variant(browser);
        for (major, os, path) in profiles.os_rows() {
            let os = variant(os);
            writeln!(
                code,
                "    (Browser::{browser}, Os::{os}, {major}, include_str!({path:?})),"
            )?;
        }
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
