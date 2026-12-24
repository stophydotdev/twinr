use std::process::Command;

use crate::Problems;

const MAX_CHANGED_LINES: usize = 8_500;
const SKIPPED: &[&str] = &["Cargo.lock", "LICENSE"];

pub(crate) fn check() -> Result<(), Problems> {
    let pull_request_base = std::env::var("GITHUB_BASE_REF")
        .ok()
        .filter(|base| !base.is_empty());
    let base = pull_request_base.as_deref().unwrap_or("main");
    let range = format!("origin/{base}...HEAD");
    let diff = Command::new("git")
        .args([
            "diff",
            "--numstat",
            "--find-renames",
            "--diff-filter=d",
            &range,
        ])
        .output();
    match diff {
        Ok(diff) if diff.status.success() => {
            within_limit(changed_lines(&String::from_utf8_lossy(&diff.stdout)), base)
        }
        _ if pull_request_base.is_none() => Ok(()),
        _ => Err(vec![format!(
            "git diff {range} failed. CI needs the full history: actions/checkout with fetch-depth: 0."
        )]),
    }
}

fn within_limit(changed: usize, base: &str) -> Result<(), Problems> {
    if changed > MAX_CHANGED_LINES {
        Err(vec![format!(
            "{changed} changed lines against {base}, over {MAX_CHANGED_LINES}. Split it into pull requests that each solve one problem."
        )])
    } else {
        Ok(())
    }
}

fn changed_lines(numstat: &str) -> usize {
    numstat
        .lines()
        .filter_map(|line| {
            let mut fields = line.splitn(3, '\t');
            let added = fields.next()?.parse::<usize>().ok()?;
            let deleted = fields.next()?.parse::<usize>().ok()?;
            let name = fields.next()?.rsplit('/').next()?;
            (!SKIPPED.contains(&name)).then_some(added + deleted)
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::{MAX_CHANGED_LINES, changed_lines, within_limit};

    #[test]
    fn lockfiles_and_binaries_do_not_count_toward_the_limit() {
        let numstat = "10\t5\tcore/src/lib.rs\n900\t0\tCargo.lock\n800\t0\tfuzz/Cargo.lock\n-\t-\tassets/icon.png\n2\t1\tREADME.md\n";
        assert_eq!(changed_lines(numstat), 18);
        assert!(within_limit(MAX_CHANGED_LINES, "main").is_ok());
        assert!(within_limit(MAX_CHANGED_LINES + 1, "main").is_err());
    }
}
