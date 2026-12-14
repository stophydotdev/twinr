//! Writes `python/twinr/_catalog.py`: the `Browser` and `Os` literal types, from the same
//! `profiles/` the core crate bundles, so a type checker rejects a browser or OS twinr lacks.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

include!("../shared/catalog.rs");

fn main() -> Result<(), Box<dyn Error>> {
    let (browsers, systems) = catalog()?;
    let mut module = String::from(
        "\"\"\"The browsers and operating systems twinr bundles, written by build.rs from profiles/.\"\"\"\n\n",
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
