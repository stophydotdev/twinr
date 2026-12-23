//! Checks the declarations in `src/bindings.rs` against BoringSSL's headers: each becomes a
//! `static_assert` that the C++ compiler sees the same type, or the same value.

use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

const HEADERS: [&str; 8] = [
    "bio.h", "chacha.h", "crypto.h", "err.h", "pem.h", "sha.h", "ssl.h", "x509.h",
];

pub(crate) fn check(tree: &Path, bindings: &Path, out: &Path) -> Result<(), Box<dyn Error>> {
    let asserts = asserts(&fs::read_to_string(bindings)?)?;
    let file = out.join("abi.cc");
    fs::write(&file, asserts)?;
    let mut build = cc::Build::new();
    build.cpp(true).std("c++17").cargo_metadata(false);
    build.include(tree.join("include")).file(file);
    build.out_dir(out).try_compile("abi")?;
    Ok(())
}

fn asserts(bindings: &str) -> Result<String, Box<dyn Error>> {
    let mut asserts = String::from("#include <type_traits>\n");
    for header in HEADERS {
        writeln!(asserts, "#include <openssl/{header}>")?;
    }
    let declarations: String = bindings
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//"))
        .collect::<Vec<_>>()
        .join(" ");
    let mut functions = 0;
    for declaration in declarations.split_inclusive([';', '{', '}']) {
        let declaration = declaration.trim().trim_end_matches(';');
        if let Some(function) = declaration.strip_prefix("fn ") {
            let (name, signature) = function.split_at(function.find('(').ok_or(function)?);
            let kind = function_type(signature, "")?;
            writeln!(
                asserts,
                "static_assert(std::is_same_v<decltype({name}), {kind}>, \"{name}\");"
            )?;
            functions += 1;
        } else if let Some(alias) = declaration.strip_prefix("pub type ") {
            let (name, kind) = alias.split_once(" = ").ok_or(alias)?;
            let signature = kind.strip_prefix("unsafe extern \"C\" fn").ok_or(kind)?;
            writeln!(
                asserts,
                "using {name} = {};",
                function_type(signature, "(*)")?
            )?;
        } else if let Some(constant) = declaration.strip_prefix("pub const ") {
            let (name, value) = constant.split_once(": ").ok_or(constant)?;
            let (_, value) = value.split_once(" = ").ok_or(constant)?;
            writeln!(asserts, "static_assert({name} == {value}, \"{name}\");")?;
        }
    }
    let declared = bindings
        .lines()
        .filter(|line| line.trim().starts_with("fn "));
    if functions == 0 || functions != declared.count() {
        return Err("src/bindings.rs has a declaration this check cannot read".into());
    }
    Ok(asserts)
}

/// `(a: c_int) -> u8` as C++'s `uint8_t (int)`, with `pointer` before the parameters.
fn function_type(signature: &str, pointer: &str) -> Result<String, Box<dyn Error>> {
    let (parameters, result) = signature.rsplit_once(')').ok_or(signature)?;
    let parameters = parameters.trim_start_matches('(').split(',');
    let parameters = parameters.map(str::trim).filter(|named| !named.is_empty());
    let kinds: Result<Vec<String>, _> = parameters
        .map(|named| c_type(named.split_once(": ").map_or(named, |(_, kind)| kind)))
        .collect();
    let result = result.trim().strip_prefix("-> ").unwrap_or("c_void");
    Ok(format!(
        "{} {pointer}({})",
        c_type(result)?,
        kinds?.join(", ")
    ))
}

fn c_type(kind: &str) -> Result<String, Box<dyn Error>> {
    if let Some(target) = kind.strip_prefix("*const ") {
        return Ok(format!("{} const *", c_type(target)?));
    }
    if let Some(target) = kind.strip_prefix("*mut ") {
        return Ok(format!("{} *", c_type(target)?));
    }
    let inner = kind
        .strip_prefix("Option<")
        .and_then(|kind| kind.strip_suffix('>'));
    if let Some(callback) = inner {
        return c_type(callback);
    }
    Ok(match kind {
        "c_int" => "int",
        "c_uint" => "unsigned",
        "c_long" => "long",
        "c_char" => "char",
        "c_void" => "void",
        "u8" => "uint8_t",
        "u16" => "uint16_t",
        "u32" => "uint32_t",
        "usize" => "size_t",
        "isize" => "ossl_ssize_t",
        named if named.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => named,
        unknown => return Err(format!("no C type for {unknown}").into()),
    }
    .to_owned())
}
