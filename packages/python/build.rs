//! Writes `python/twinr/_catalog.py`: the `Browser` and `Os` literal types, from the profiles
//! the core crate bundles, so a type checker rejects a browser or OS twinr lacks.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn catalog() -> Result<(BTreeSet<String>, BTreeSet<String>), Box<dyn Error>> {
    let names = |key: &str| -> Result<BTreeSet<String>, std::env::VarError> {
        Ok(std::env::var(key)?.split(',').map(str::to_owned).collect())
    };
    Ok((names("DEP_TWINR_BROWSERS")?, names("DEP_TWINR_SYSTEMS")?))
}

fn main() -> Result<(), Box<dyn Error>> {
    let (browsers, systems) = catalog()?;
    let mut module = String::from(
        "\"\"\"The browsers and operating systems twinr bundles, written by build.rs.\"\"\"\n\n",
    );
    module.push_str("from typing import Literal\n\n");
    writeln!(module, "Browser = Literal[{}]", quoted(&browsers))?;
    writeln!(module, "Os = Literal[{}]", quoted(&systems))?;
    let manifest = std::env::var("CARGO_MANIFEST_DIR")?;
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
