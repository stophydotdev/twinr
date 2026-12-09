//! Checks that no lint expresses: file size, the `AGENTS.md` budget, plain comments, and unsafe
//! code outside `ffi/`.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

use crate::Problems;

const MAX_TOKENS: usize = 3_000;
const AGENTS_MAX_TOKENS: usize = 1_000;
const BYTES_PER_TOKEN: usize = 4;
const SKIPPED: &[&str] = &["Cargo.lock"];
const UNSAFE_HOME: &str = "ffi/";

pub(crate) fn check() -> Result<(), Problems> {
    let files = files().map_err(|problem| vec![problem])?;
    let problems: Problems = files
        .iter()
        .filter(|path| !SKIPPED.contains(&path.as_str()))
        .flat_map(|path| check_file(path))
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

fn files() -> Result<Vec<String>, String> {
    let output = Command::new("git")
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .output()
        .map_err(|error| format!("git ls-files: {error}"))?;
    if !output.status.success() {
        return Err("git ls-files failed".to_owned());
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .split('\0')
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect())
}

fn check_file(path: &str) -> Problems {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Vec::new(),
        Err(error) => return vec![format!("{path}: {error}")],
    };
    let mut problems: Problems = oversized(path, bytes.len()).into_iter().collect();
    if Path::new(path)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("rs"))
    {
        let source = String::from_utf8_lossy(&bytes);
        problems.extend(plain_comments(path, &source));
        problems.extend(unsafe_allowances(path, &source));
    }
    problems
}

fn oversized(path: &str, bytes: usize) -> Option<String> {
    let tokens = bytes / BYTES_PER_TOKEN;
    if path == "AGENTS.md" {
        return (tokens > AGENTS_MAX_TOKENS).then(|| {
            format!(
                "{path}: {tokens} tokens, over {AGENTS_MAX_TOKENS}. Every agent loads it on every turn: move detail into a doc it points to."
            )
        });
    }
    (tokens > MAX_TOKENS).then(|| {
        format!(
            "{path}: {tokens} tokens, over {MAX_TOKENS}. Split it into files named for each job."
        )
    })
}

fn plain_comments(path: &str, source: &str) -> Problems {
    source
        .lines()
        .enumerate()
        .filter(|(_, line)| is_plain_comment(line))
        .map(|(index, _)| {
            format!(
                "{path}:{}: plain comment. Name the code so it explains itself, or write /// docs on a public item.",
                index + 1
            )
        })
        .collect()
}

fn is_plain_comment(line: &str) -> bool {
    let line = line.trim_start();
    let line_comment =
        line.starts_with("//") && !line.starts_with("///") && !line.starts_with("//!");
    let block_comment =
        line.starts_with("/*") && !line.starts_with("/**") && !line.starts_with("/*!");
    line_comment || block_comment
}

/// Each `allow` or `expect` of `unsafe_code` outside `ffi/`, the one crate unsafe code may live in.
fn unsafe_allowances(path: &str, source: &str) -> Problems {
    if path.starts_with(UNSAFE_HOME) {
        return Vec::new();
    }
    let lines: Vec<&str> = source.lines().collect();
    (0..lines.len())
        .filter(|&index| lines.get(index..).is_some_and(allows_unsafe))
        .map(|index| {
            format!(
                "{path}:{}: allows unsafe_code. Unsafe code lives only in {UNSAFE_HOME}: add a safe wrapper there.",
                index + 1
            )
        })
        .collect()
}

/// Whether `lines` start with an attribute, possibly spanning lines, that allows or expects
/// `unsafe_code`.
fn allows_unsafe(lines: &[&str]) -> bool {
    let Some(first) = lines.first().map(|line| line.trim_start()) else {
        return false;
    };
    if !first.starts_with("#[") && !first.starts_with("#![") {
        return false;
    }
    let mut attribute = String::new();
    let mut depth = 0_usize;
    for character in lines.iter().flat_map(|line| line.chars()) {
        if !character.is_whitespace() {
            attribute.push(character);
        }
        match character {
            '[' => depth += 1,
            ']' if depth == 1 => break,
            ']' => depth -= 1,
            _ => {}
        }
    }
    (attribute.contains("allow(") || attribute.contains("expect("))
        && attribute.contains("unsafe_code")
}

#[cfg(test)]
mod tests {
    use super::{is_plain_comment, oversized, plain_comments, unsafe_allowances};

    #[test]
    fn docs_pass_and_plain_comments_fail() {
        assert!(!is_plain_comment("/// Launches Chromium."));
        assert!(!is_plain_comment("//! The crate."));
        assert!(!is_plain_comment("let url = \"https://example.com\";"));
        assert!(is_plain_comment("    // increment the counter"));
        assert!(is_plain_comment("/* disabled */"));
    }

    #[test]
    fn plain_comments_report_their_line() {
        let problems = plain_comments("a.rs", "fn a() {}\n// why\nfn b() {}\n");
        assert_eq!(problems.len(), 1);
        assert!(problems[0].starts_with("a.rs:2:"));
    }

    #[test]
    fn unsafe_code_may_be_allowed_only_in_ffi() {
        let source = [
            "#![allow(unsafe_code)]",
            "#[expect(clippy::cast_possible_truncation, reason = \"bytes\")]",
            "fn a() {}",
            "#[expect(",
            "    unsafe_code,",
            "    reason = \"BoringSSL copies the buffer\"",
            ")]",
            "fn b() {}",
        ]
        .join("\n");
        let problems = unsafe_allowances("tls/src/lib.rs", &source);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].starts_with("tls/src/lib.rs:1:"));
        assert!(problems[1].starts_with("tls/src/lib.rs:4:"));
        assert_eq!(
            unsafe_allowances("ffi/src/lib.rs", &source),
            Vec::<String>::new()
        );
    }

    #[test]
    fn size_limit_is_three_thousand_tokens() {
        assert!(oversized("a.rs", 12_000).is_none());
        assert!(oversized("a.rs", 12_004).is_some());
    }

    #[test]
    fn agents_md_limit_is_one_thousand_tokens() {
        assert!(oversized("AGENTS.md", 4_000).is_none());
        assert!(oversized("AGENTS.md", 4_004).is_some());
    }
}
