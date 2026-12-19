//! Builds BoringSSL's `crypto` and `ssl` with the `cc` crate from the source lists in its
//! `gen/sources.cmake`, so a build needs a C++ compiler and no CMake.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::config::Config;

const LIBRARIES: [(&str, &[&str]); 2] = [
    ("crypto", &["BCM_SOURCES", "CRYPTO_SOURCES"]),
    ("ssl", &["SSL_SOURCES"]),
];

/// Compiles `libcrypto` and `libssl` from `source` into a folder of `OUT_DIR` and returns it.
/// Windows builds without assembly: BoringSSL's Windows assembly needs NASM.
pub(crate) fn build(config: &Config, source: &Path, prefix: &str) -> io::Result<PathBuf> {
    let lists = fs::read_to_string(source.join("gen/sources.cmake"))?;
    let out = config.out_dir.join("bssl-build");
    fs::create_dir_all(&out)?;
    let assembly = config.target_os != "windows";
    for (library, groups) in LIBRARIES {
        let mut build = base(config, source, prefix, &out);
        if !assembly {
            build.define("OPENSSL_NO_ASM", None);
        }
        for group in groups {
            build.files(listed(&lists, group, source)?);
            if assembly {
                build.files(listed(&lists, &format!("{group}_ASM"), source).unwrap_or_default());
            }
        }
        build.try_compile(library).map_err(io::Error::other)?;
    }
    Ok(out)
}

fn base(config: &Config, source: &Path, prefix: &str, out: &Path) -> cc::Build {
    let mut build = cc::Build::new();
    build
        .cpp(true)
        .std("c++17")
        .warnings(false)
        .cargo_metadata(false)
        .out_dir(out)
        .include(source.join("include"))
        .define("BORINGSSL_IMPLEMENTATION", None)
        .define("BORINGSSL_PREFIX", prefix);
    if config.target_env == "msvc" {
        build.flag("/utf-8").flag("/Zc:__cplusplus");
        for define in ["_HAS_EXCEPTIONS=0", "WIN32_LEAN_AND_MEAN", "NOMINMAX", "_CRT_SECURE_NO_WARNINGS"] {
            let (name, value) = define.split_once('=').map_or((define, None), |(n, v)| (n, Some(v)));
            build.define(name, value);
        }
    } else {
        for flag in ["-fno-strict-aliasing", "-fno-common", "-fvisibility=hidden", "-fno-exceptions", "-fno-rtti"] {
            build.flag(flag);
        }
    }
    build
}

/// The files `sources.cmake` lists under `name`, as paths in `source`.
fn listed(lists: &str, name: &str, source: &Path) -> io::Result<Vec<PathBuf>> {
    let opening = format!("set(\n  {name}\n");
    let start = lists
        .find(&opening)
        .ok_or_else(|| io::Error::other(format!("gen/sources.cmake lists no {name}")))?;
    let body = &lists[start + opening.len()..];
    let end = body.find(')').unwrap_or(body.len());
    Ok(body[..end]
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|file| source.join(file))
        .collect())
}
