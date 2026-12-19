//! Lists the Chrome Root Store's certificates, `roots/*.der`, as `chrome_roots.rs` in `OUT_DIR`:
//! a slice of each file's SHA-256 name and its bytes, so adding or dropping a root is data only.

use std::error::Error;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::PathBuf;
use std::{env, fs, io};

fn main() -> Result<(), Box<dyn Error>> {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let roots = manifest.join("roots");
    writeln!(io::stdout(), "cargo::rerun-if-changed={}", roots.display())?;
    let mut files: Vec<PathBuf> = fs::read_dir(&roots)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<_, _>>()?;
    files.retain(|path| path.extension().is_some_and(|extension| extension == "der"));
    files.sort();
    let mut listed = String::from("&[\n");
    for path in files {
        let name = path
            .file_stem()
            .and_then(|name| name.to_str())
            .ok_or("a root name")?;
        let path = path.to_str().ok_or("a root path")?;
        writeln!(listed, "    ({name:?}, include_bytes!({path:?})),")?;
    }
    listed.push(']');
    let out = PathBuf::from(env::var("OUT_DIR")?).join("chrome_roots.rs");
    fs::write(out, listed)?;
    Ok(())
}
