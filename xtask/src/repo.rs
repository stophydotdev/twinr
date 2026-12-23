use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

use crate::Problems;

const MAX_TOKENS: usize = 3_000;
const AGENTS_MAX_TOKENS: usize = 1_000;
const BYTES_PER_TOKEN: usize = 4;
const UNSAFE_HOME: &str = "crates/twinr/src/tls/ffi.rs";
const UNSAFE_SUBMODULES: &str = "crates/twinr/src/tls/ffi/";
/// BoringSSL's Windows assembly as NASM assembled it, which nobody reads.
const ASSEMBLED: &str = "crates/twinr-boring-sys/prebuilt/";
/// Only declares BoringSSL's functions, which is unsafe in itself.
const UNSAFE_DECLARATIONS: &str = "crates/twinr-boring-sys/src/";

pub(crate) fn check() -> Result<(), Problems> {
    let listed = Command::new("git")
        .args("ls-files -z --cached --others --exclude-standard".split(' '))
        .output()
        .map_err(|error| vec![format!("git ls-files: {error}")])?;
    if !listed.status.success() {
        return Err(vec!["git ls-files failed".to_owned()]);
    }
    let problems: Problems = String::from_utf8_lossy(&listed.stdout)
        .split('\0')
        .filter(|path| !path.is_empty() && path.rsplit('/').next() != Some("Cargo.lock"))
        .flat_map(check_file)
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

fn check_file(path: &str) -> Problems {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Vec::new(),
        Err(error) => return vec![format!("{path}: {error}")],
    };
    let mut problems: Problems = oversized(path, bytes.len()).into_iter().collect();
    let extension = Path::new(path).extension();
    if extension.is_some_and(|extension| extension.eq_ignore_ascii_case("rs")) {
        let source = String::from_utf8_lossy(&bytes);
        problems.extend(line_problems(path, &source));
    }
    problems
}

fn oversized(path: &str, bytes: usize) -> Option<String> {
    if path.starts_with(ASSEMBLED) {
        return None;
    }
    let tokens = bytes / BYTES_PER_TOKEN;
    let (limit, advice) = if path == "AGENTS.md" {
        (
            AGENTS_MAX_TOKENS,
            "Every agent loads it on every turn: move detail into a doc it points to.",
        )
    } else {
        (MAX_TOKENS, "Split it into files named for each job.")
    };
    (tokens > limit).then(|| format!("{path}: {tokens} tokens, over {limit}. {advice}"))
}

fn line_problems(path: &str, source: &str) -> Problems {
    let lines: Vec<&str> = source.lines().collect();
    let mut problems = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let number = index + 1;
        if is_plain_comment(line) {
            problems.push(format!("{path}:{number}: plain comment. Name the code so it explains itself, or write /// docs on a public item."));
        }
        if path != UNSAFE_HOME
            && !path.starts_with(UNSAFE_SUBMODULES)
            && !path.starts_with(UNSAFE_DECLARATIONS)
            && lines.get(index..).is_some_and(allows_unsafe)
        {
            problems.push(format!("{path}:{number}: allows unsafe_code. Unsafe code lives only in {UNSAFE_HOME} and {UNSAFE_SUBMODULES}: add a safe wrapper there."));
        }
    }
    problems
}

fn is_plain_comment(line: &str) -> bool {
    let starts = |prefixes: &[&str]| {
        prefixes
            .iter()
            .any(|prefix| line.trim_start().starts_with(prefix))
    };
    starts(&["//", "/*"]) && !starts(&["///", "//!", "/**", "/*!"])
}

fn allows_unsafe(lines: &[&str]) -> bool {
    let first = lines.first().map(|line| line.trim_start());
    if !first.is_some_and(|line| line.starts_with("#[") || line.starts_with("#![")) {
        return false;
    }
    let mut depth = 0_usize;
    let attribute: String = (lines.iter().flat_map(|line| line.chars()))
        .filter(|character| !character.is_whitespace())
        .skip_while(|character| *character != '[')
        .take_while(|character| {
            match character {
                '[' => depth += 1,
                ']' => depth = depth.saturating_sub(1),
                _ => {}
            }
            depth > 0
        })
        .collect();
    (attribute.contains("allow(") || attribute.contains("expect("))
        && attribute.contains("unsafe_code")
}

#[cfg(test)]
mod tests {
    use super::{line_problems, oversized};

    #[test]
    fn plain_comments_fail_on_their_line_and_docs_pass() {
        let source =
            "/// Launches.\n//! The crate.\nlet url = \"https://a\";\n    // why\n/* off */";
        let problems = line_problems("a.rs", source);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].starts_with("a.rs:4:"));
        assert!(problems[1].starts_with("a.rs:5:"));
    }

    #[test]
    fn unsafe_code_may_be_allowed_only_in_tls_ffi() {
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
        let problems = line_problems("crates/twinr/src/tls.rs", &source);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].starts_with("crates/twinr/src/tls.rs:1:"));
        assert!(problems[1].starts_with("crates/twinr/src/tls.rs:4:"));
        for home in [
            "crates/twinr/src/tls/ffi.rs",
            "crates/twinr/src/tls/ffi/x509.rs",
            "crates/twinr-boring-sys/src/lib.rs",
        ] {
            assert_eq!(line_problems(home, &source), Vec::<String>::new());
        }
        assert_eq!(
            line_problems("crates/twinr/src/tls/ffi_extra.rs", &source).len(),
            2
        );
    }

    #[test]
    fn files_stay_under_three_thousand_tokens_and_agents_md_under_one_thousand() {
        assert!(oversized("a.rs", 12_000).is_none());
        assert!(oversized("a.rs", 12_004).is_some());
        assert!(oversized("AGENTS.md", 4_000).is_none());
        assert!(oversized("AGENTS.md", 4_004).is_some());
    }
}
