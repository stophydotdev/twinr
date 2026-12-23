//! Builds the patched BoringSSL twinr links: fetches its pinned source, applies `patches/`,
//! compiles it with every symbol prefixed and checks `src/bindings.rs` against its headers.

mod abi;
mod compile;
mod patch;
mod source;

use std::error::Error;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::{env, fs};

/// Every BoringSSL symbol is built as `TWINR_<name>` through BoringSSL's own `BORINGSSL_PREFIX`.
const PREFIX: &str = "TWINR";
const LIBRARIES: [&str; 2] = ["ssl", "crypto"];

fn main() -> ExitCode {
    let Err(error) = run() else {
        return ExitCode::SUCCESS;
    };
    let message = error.to_string().replace('\n', "\ncargo::error=");
    emit(&format!("error={message}")).ok();
    ExitCode::FAILURE
}

fn run() -> Result<(), Box<dyn Error>> {
    for path in ["build", "patches", "prebuilt", "src/bindings.rs"] {
        emit(&format!("rerun-if-changed={path}"))?;
    }
    if variable("DOCS_RS")?.is_some() {
        return Ok(());
    }
    let out = directory("OUT_DIR")?;
    let built = if let Some(built) = variable("BORING_BSSL_PATH")? {
        built
    } else {
        let manifest = directory("CARGO_MANIFEST_DIR")?;
        let tree = source::patched(&manifest, &out)?;
        abi::check(&tree, &manifest.join("src/bindings.rs"), &out)?;
        compile::build(&tree, &manifest, &out)?
    };
    link(&built)?;
    if let Some(install) = variable("BORING_BSSL_INSTALL_DIR")? {
        for library in LIBRARIES {
            let name = file_name(library)?;
            fs::copy(built.join(&name), install.join(&name))?;
        }
    }
    Ok(())
}

fn link(built: &Path) -> Result<(), Box<dyn Error>> {
    emit(&format!("rustc-link-search=native={}", built.display()))?;
    for library in LIBRARIES {
        emit(&format!("rustc-link-lib=static={library}"))?;
    }
    if target("OS")? == "windows" {
        emit("rustc-link-lib=advapi32")?;
    }
    let runtime = variable("BORING_BSSL_RUST_CPPLIB")?;
    let runtime = match &runtime {
        Some(named) => named.to_str(),
        None => match target("OS")?.as_str() {
            "macos" | "ios" | "tvos" | "freebsd" | "openbsd" | "android" => Some("c++"),
            _ if target("ENV")? == "msvc" => None,
            _ => Some("stdc++"),
        },
    };
    if let Some(runtime) = runtime {
        emit(&format!("rustc-link-lib={runtime}"))?;
    }
    Ok(())
}

fn file_name(library: &str) -> Result<String, Box<dyn Error>> {
    Ok(if target("ENV")? == "msvc" {
        format!("{library}.lib")
    } else {
        format!("lib{library}.a")
    })
}

/// Hands Cargo one `cargo::` instruction.
fn emit(instruction: &str) -> io::Result<()> {
    writeln!(io::stdout(), "cargo::{instruction}")
}

fn variable(name: &str) -> io::Result<Option<PathBuf>> {
    emit(&format!("rerun-if-env-changed={name}"))?;
    let value = env::var_os(name).filter(|value| !value.is_empty());
    Ok(value.map(PathBuf::from))
}

fn directory(name: &str) -> io::Result<PathBuf> {
    let missing = || io::Error::other(format!("Cargo set no {name}"));
    env::var_os(name).map(PathBuf::from).ok_or_else(missing)
}

/// The target's `CARGO_CFG_TARGET_<key>`.
fn target(key: &str) -> io::Result<String> {
    env::var(format!("CARGO_CFG_TARGET_{key}")).map_err(io::Error::other)
}
