//! Builds BoringSSL's `crypto` and `ssl` with the `cc` crate from the source lists in its
//! `gen/sources.cmake`, so a build needs a C++ compiler and no `CMake`.
//!
//! The assembly is the one BoringSSL's `CMake` build has: the `_ASM` lists, or on `x86_64` Windows
//! the `_NASM` lists, assembled by NASM when it is on `PATH` or named by `NASM`. Without NASM
//! there, the objects in `prebuilt/x86_64-pc-windows-msvc` are linked instead: NASM's output for
//! the pinned source, from `nasm -f win64 --reproducible -DBORINGSSL_PREFIX=TWINR -Igen/
//! -Iinclude/`. Without the assembly, BoringSSL detects no AES instructions and offers `ChaCha20`
//! first, which no profile sends.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use crate::{PREFIX, target};

const LIBRARIES: [(&str, &[&str]); 2] = [
    ("crypto", &["BCM_SOURCES", "CRYPTO_SOURCES"]),
    ("ssl", &["SSL_SOURCES"]),
];
const WINDOWS_DEFINES: [(&str, Option<&str>); 4] = [
    ("_HAS_EXCEPTIONS", Some("0")),
    ("WIN32_LEAN_AND_MEAN", None),
    ("NOMINMAX", None),
    ("_CRT_SECURE_NO_WARNINGS", None),
];
const UNIX_FLAGS: [&str; 5] = [
    "-fno-strict-aliasing",
    "-fno-common",
    "-fvisibility=hidden",
    "-fno-exceptions",
    "-fno-rtti",
];

/// Compiles both libraries from `tree` into a folder of `out` and returns it.
pub(crate) fn build(tree: &Path, manifest: &Path, out: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let lists = fs::read_to_string(tree.join("gen/sources.cmake"))?;
    let folder = out.join("built");
    fs::create_dir_all(&folder)?;
    let nasm = target("OS")? == "windows" && target("ARCH")? == "x86_64";
    let kind = if nasm { "NASM" } else { "ASM" };
    for (library, groups) in LIBRARIES {
        let mut build = base(tree, &folder)?;
        let mut assembly = Vec::new();
        for group in groups {
            build.files(listed(&lists, group, tree).ok_or("gen/sources.cmake lacks a list")?);
            assembly.extend(listed(&lists, &format!("{group}_{kind}"), tree).unwrap_or_default());
        }
        if nasm {
            build.objects(nasm_objects(tree, manifest, out, &assembly)?);
        } else {
            build.files(assembly);
        }
        build.try_compile(library)?;
    }
    Ok(folder)
}

fn base(tree: &Path, folder: &Path) -> Result<cc::Build, Box<dyn Error>> {
    let mut build = cc::Build::new();
    build.cpp(true).std("c++17").warnings(false);
    build.cargo_metadata(false).out_dir(folder);
    build.include(tree.join("include"));
    build.define("BORINGSSL_IMPLEMENTATION", None);
    build.define("BORINGSSL_PREFIX", PREFIX);
    if target("OS")? == "windows" {
        for (name, value) in WINDOWS_DEFINES {
            build.define(name, value);
        }
    }
    if target("ENV")? == "msvc" {
        build.flag("/utf-8").flag("/Zc:__cplusplus");
    } else {
        build.flags(UNIX_FLAGS);
    }
    Ok(build)
}

/// The files `sources.cmake` lists under `name`, as paths in `tree`.
fn listed(lists: &str, name: &str, tree: &Path) -> Option<Vec<PathBuf>> {
    let (_, body) = lists.split_once(&format!("set(\n  {name}\n"))?;
    let (body, _) = body.split_once(')')?;
    let files = body.lines().map(str::trim).filter(|line| !line.is_empty());
    Some(files.map(|file| tree.join(file)).collect())
}

fn nasm_objects(
    tree: &Path,
    manifest: &Path,
    out: &Path,
    files: &[PathBuf],
) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let nasm = nasm_program()?;
    let folder = if nasm.is_some() {
        out.join("nasm")
    } else {
        manifest.join("prebuilt/x86_64-pc-windows-msvc")
    };
    fs::create_dir_all(&folder)?;
    let mut objects = Vec::new();
    for file in files {
        if fs::read_to_string(file)?.contains("__OUTPUT_FORMAT__, win32") {
            continue;
        }
        let object = folder.join(file.with_extension("obj").file_name().ok_or("no name")?);
        if let Some(nasm) = &nasm {
            assemble(nasm, tree, file, &object)?;
        }
        objects.push(object);
    }
    Ok(objects)
}

fn assemble(nasm: &Path, tree: &Path, file: &Path, object: &Path) -> Result<(), Box<dyn Error>> {
    let mut command = Command::new(nasm);
    command
        .current_dir(tree)
        .args(["-f", "win64", "--reproducible"]);
    command.arg(format!("-DBORINGSSL_PREFIX={PREFIX}"));
    command
        .args(["-Igen/", "-Iinclude/", "-o"])
        .arg(object)
        .arg(file);
    if command.status()?.success() {
        Ok(())
    } else {
        Err(format!("nasm failed on {}", file.display()).into())
    }
}

fn nasm_program() -> Result<Option<PathBuf>, Box<dyn Error>> {
    if let Some(named) = crate::variable("NASM")? {
        return Ok(Some(named));
    }
    let name = if cfg!(windows) { "nasm.exe" } else { "nasm" };
    let paths = env::var_os("PATH").unwrap_or_default();
    let mut found = env::split_paths(&paths).map(|folder| folder.join(name));
    Ok(found.find(|program| program.is_file()))
}
