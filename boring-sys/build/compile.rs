//! Builds BoringSSL's `crypto` and `ssl` with the `cc` crate from the source lists in its
//! `gen/sources.cmake`, so a build needs a C++ compiler and no CMake.

use std::env;
use std::fs;
use std::io;
use std::process::Command;
use std::path::{Path, PathBuf};

use crate::config::Config;

const LIBRARIES: [(&str, &[&str]); 2] = [
    ("crypto", &["BCM_SOURCES", "CRYPTO_SOURCES"]),
    ("ssl", &["SSL_SOURCES"]),
];

/// Compiles `libcrypto` and `libssl` from `source` into a folder of `OUT_DIR` and returns it,
/// with BoringSSL's assembly as its CMake build has it: the `_ASM` lists, or on x86_64 Windows
/// the `_NASM` lists, assembled by NASM when it is on `PATH` or named by `NASM`. Without NASM
/// there, the objects in `prebuilt/x86_64-pc-windows-msvc` are linked instead: NASM's output for
/// the pinned source with the `TWINR` prefix, from
/// `nasm -f win64 --reproducible -DBORINGSSL_PREFIX=TWINR -Igen/ -Iinclude/`. Without the
/// assembly, BoringSSL detects no AES instructions and offers ChaCha20 first, which no profile
/// sends.
pub(crate) fn build(config: &Config, source: &Path, prefix: &str) -> io::Result<PathBuf> {
    let lists = fs::read_to_string(source.join("gen/sources.cmake"))?;
    let out = config.out_dir.join("bssl-build");
    fs::create_dir_all(&out)?;
    let nasm = config.target_os == "windows" && config.target_arch == "x86_64";
    for (library, groups) in LIBRARIES {
        let mut build = base(config, source, prefix, &out);
        for group in groups {
            build.files(listed(&lists, group, source)?);
            let kind = if nasm { "NASM" } else { "ASM" };
            let assembly = listed(&lists, &format!("{group}_{kind}"), source).unwrap_or_default();
            if nasm {
                let x86_64 = assembly.into_iter().filter(|file| !is_win32_only(file));
                let x86_64: Vec<PathBuf> = x86_64.collect();
                build.objects(nasm_objects(config, source, prefix, &x86_64)?);
            } else {
                build.files(assembly);
            }
        }
        build.try_compile(library).map_err(io::Error::other)?;
    }
    Ok(out)
}

/// Whether `file` is 32-bit x86 assembly, which BoringSSL wraps in `%ifidn __OUTPUT_FORMAT__,
/// win32` so it assembles to an empty object on x86_64.
fn is_win32_only(file: &Path) -> bool {
    fs::read_to_string(file).is_ok_and(|text| text.contains("__OUTPUT_FORMAT__, win32"))
}

fn nasm_objects(config: &Config, source: &Path, prefix: &str, files: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let object = |file: &Path| -> io::Result<String> {
        let stem = file.file_stem().and_then(|stem| stem.to_str());
        stem.map(|stem| format!("{stem}.obj"))
            .ok_or_else(|| io::Error::other(format!("{} has no name", file.display())))
    };
    println!("cargo:rerun-if-env-changed=NASM");
    let Some(nasm) = nasm_program() else {
        if config.env.source_path.is_some() {
            return Err(io::Error::other(
                "BORING_BSSL_SOURCE_PATH needs NASM on PATH or in NASM: the prebuilt objects match only the pinned source",
            ));
        }
        let prebuilt = config.manifest_dir.join("prebuilt").join("x86_64-pc-windows-msvc");
        return files.iter().map(|file| Ok(prebuilt.join(object(file)?))).collect();
    };
    let out = config.out_dir.join("nasm");
    fs::create_dir_all(&out)?;
    let mut objects = Vec::new();
    for file in files {
        let target = out.join(object(file)?);
        let status = Command::new(&nasm)
            .current_dir(source)
            .args(["-f", "win64", "--reproducible"])
            .arg(format!("-DBORINGSSL_PREFIX={prefix}"))
            .args(["-Igen/", "-Iinclude/", "-o"])
            .arg(&target)
            .arg(file)
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!("nasm failed on {}", file.display())));
        }
        objects.push(target);
    }
    Ok(objects)
}

fn nasm_program() -> Option<PathBuf> {
    if let Some(path) = env::var_os("NASM").filter(|path| !path.is_empty()) {
        return Some(PathBuf::from(path));
    }
    let name = if cfg!(windows) { "nasm.exe" } else { "nasm" };
    let paths = env::var_os("PATH")?;
    env::split_paths(&paths)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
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
    if config.target_os == "windows" {
        for define in ["_HAS_EXCEPTIONS=0", "WIN32_LEAN_AND_MEAN", "NOMINMAX", "_CRT_SECURE_NO_WARNINGS"] {
            let (name, value) = define.split_once('=').map_or((define, None), |(n, v)| (n, Some(v)));
            build.define(name, value);
        }
    }
    if config.target_env == "msvc" {
        build.flag("/utf-8").flag("/Zc:__cplusplus");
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
