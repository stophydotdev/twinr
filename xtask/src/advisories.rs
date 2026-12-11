use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use crate::Problems;

const CRATE: &str = "boring-sys";
const BORING_REPO: &str = "cloudflare/boring";
const OSV: &str = "https://api.osv.dev/v1/query";
/// The crates twinr builds from its `vendor/boring-5.6.1` branch, which `cargo deny` skips as
/// git packages, so their crates.io releases of the same version are asked about instead.
const FORKED: [&str; 3] = ["boring", "boring-sys", "tokio-boring"];
const DENY_OUTPUT_CHARS: usize = 20_000;

pub(crate) fn run() -> Result<(), Problems> {
    let lock =
        fs::read_to_string("Cargo.lock").map_err(|error| vec![format!("Cargo.lock: {error}")])?;
    let version =
        locked_version(&lock, CRATE).ok_or_else(|| vec![format!("Cargo.lock has no {CRATE}")])?;
    let boring = vcs_commit(&crate_file(version, ".cargo_vcs_info.json")?)
        .ok_or_else(|| vec![format!("{CRATE} {version} records no git commit")])?;
    let tree = command(
        "gh",
        &[
            "api",
            &format!("repos/{BORING_REPO}/contents/{CRATE}/deps/boringssl?ref={boring}"),
        ],
    )?;
    let boringssl = submodule_commit(&tree).ok_or_else(|| {
        vec![format!(
            "{CRATE} {version} pins no BoringSSL submodule at {boring}"
        )]
    })?;
    let query = format!(r#"{{"commit":"{boringssl}"}}"#);
    let osv = command("curl", &["-fsS", "--retry", "3", "-d", &query, OSV])?;
    let mut forked = Vec::new();
    for name in FORKED {
        let package = format!(
            r#"{{"package":{{"name":"{name}","ecosystem":"crates.io"}},"version":"{version}"}}"#
        );
        let answer = command("curl", &["-fsS", "--retry", "3", "-d", &package, OSV])?;
        forked.extend(osv_ids(&answer));
    }
    let deny = Command::new("cargo")
        .args(["deny", "--all-features", "check", "advisories"])
        .output()
        .map_err(|error| vec![format!("cargo deny: {error}")])?;
    let deny_output =
        (!deny.status.success()).then(|| String::from_utf8_lossy(&deny.stderr).into_owned());
    let found = report(
        &Revision {
            version,
            boring: &boring,
            boringssl: &boringssl,
        },
        &osv_ids(&osv),
        &forked,
        deny_output.as_deref(),
    );
    if found.is_empty() {
        writeln!(std::io::stderr().lock(), "{CRATE} {version}, BoringSSL {boringssl} and the dependency tree have no known advisories").ok();
    } else {
        write!(std::io::stdout().lock(), "{found}").ok();
    }
    Ok(())
}

struct Revision<'a> {
    version: &'a str,
    boring: &'a str,
    boringssl: &'a str,
}

fn command(program: &str, args: &[&str]) -> Result<String, Problems> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|error| vec![format!("{program}: {error}")])?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(vec![format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        )])
    }
}

fn crate_file(version: &str, member: &str) -> Result<String, Problems> {
    let url = format!("https://static.crates.io/crates/{CRATE}/{CRATE}-{version}.crate");
    let archive = Command::new("curl")
        .args(["-fsSL", "--retry", "3", &url])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| vec![format!("curl: {error}")])?;
    let file = Command::new("tar")
        .args(["-xzO", &format!("{CRATE}-{version}/{member}")])
        .stdin(
            archive
                .stdout
                .ok_or_else(|| vec!["curl: no output".to_owned()])?,
        )
        .output()
        .map_err(|error| vec![format!("tar: {error}")])?;
    if file.status.success() {
        Ok(String::from_utf8_lossy(&file.stdout).into_owned())
    } else {
        Err(vec![format!("{url}: no {member}")])
    }
}

fn locked_version<'a>(lock: &'a str, name: &str) -> Option<&'a str> {
    let mut lines = lock.lines();
    lines.find(|line| *line == format!("name = \"{name}\""))?;
    lines
        .next()?
        .strip_prefix("version = \"")?
        .strip_suffix('"')
}

fn vcs_commit(info: &str) -> Option<String> {
    let info: serde_json::Value = serde_json::from_str(info).ok()?;
    Some(info.get("git")?.get("sha1")?.as_str()?.to_owned())
}

fn submodule_commit(contents: &str) -> Option<String> {
    let contents: serde_json::Value = serde_json::from_str(contents).ok()?;
    (contents.get("type")?.as_str()? == "submodule").then_some(())?;
    Some(contents.get("sha")?.as_str()?.to_owned())
}

fn osv_ids(response: &str) -> Vec<String> {
    let response: serde_json::Value = serde_json::from_str(response).unwrap_or_default();
    let vulns = response.get("vulns").and_then(serde_json::Value::as_array);
    vulns
        .into_iter()
        .flatten()
        .filter_map(|vuln| Some(vuln.get("id")?.as_str()?.to_owned()))
        .collect()
}

fn report(
    revision: &Revision<'_>,
    osv: &[String],
    forked: &[String],
    deny: Option<&str>,
) -> String {
    let mut sections = Vec::new();
    let links = |ids: &[String]| -> String {
        let links: Vec<String> = ids
            .iter()
            .map(|id| format!("[{id}](https://osv.dev/vulnerability/{id})"))
            .collect();
        links.join(", ")
    };
    if !osv.is_empty() {
        let Revision {
            version,
            boring,
            boringssl,
        } = revision;
        sections.push(format!(
            "## BoringSSL\n\n{CRATE} {version} (boring {boring}) builds BoringSSL {boringssl}, which OSV lists under {}.\n",
            links(osv)
        ));
    }
    if !forked.is_empty() {
        sections.push(format!(
            "## boring crates\n\nboring, boring-sys and tokio-boring {}, which twinr builds from its vendor/boring-5.6.1 branch, are listed under {}.\n",
            revision.version,
            links(forked)
        ));
    }
    if let Some(deny) = deny {
        let shown: String = deny.chars().take(DENY_OUTPUT_CHARS).collect();
        sections.push(format!(
            "## Dependency tree\n\n`cargo deny check advisories` fails:\n\n```\n{shown}\n```\n"
        ));
    }
    sections.join("\n")
}

#[cfg(test)]
mod tests {
    use super::{Revision, locked_version, osv_ids, report, submodule_commit, vcs_commit};

    #[test]
    fn the_locked_version_is_the_one_under_the_crate_name() {
        let lock = "[[package]]\nname = \"boring\"\nversion = \"5.6.1\"\n\n[[package]]\nname = \"boring-sys\"\nversion = \"5.6.2\"\n";
        assert_eq!(locked_version(lock, "boring-sys"), Some("5.6.2"));
        assert_eq!(locked_version(lock, "boring"), Some("5.6.1"));
        assert_eq!(locked_version(lock, "ring"), None);
    }

    #[test]
    fn commits_come_from_the_vcs_info_and_the_submodule_entry() {
        assert_eq!(
            vcs_commit(r#"{"git":{"sha1":"bc01"},"path_in_vcs":"boring-sys"}"#).as_deref(),
            Some("bc01")
        );
        assert_eq!(vcs_commit("{}"), None);
        assert_eq!(
            submodule_commit(r#"{"type":"submodule","sha":"d3bf"}"#).as_deref(),
            Some("d3bf")
        );
        assert_eq!(submodule_commit(r#"{"type":"file","sha":"d3bf"}"#), None);
    }

    #[test]
    fn osv_answers_list_ids_and_an_empty_answer_lists_none() {
        assert_eq!(
            osv_ids(r#"{"vulns":[{"id":"OSV-1"},{"id":"CVE-2"}]}"#),
            ["OSV-1", "CVE-2"]
        );
        assert_eq!(osv_ids("{}").len(), 0);
    }

    #[test]
    fn a_clean_run_reports_nothing_and_each_finding_gets_a_section() {
        let revision = Revision {
            version: "5.6.1",
            boring: "bc01",
            boringssl: "d3bf",
        };
        assert_eq!(report(&revision, &[], &[], None), "");
        let found = report(
            &revision,
            &["OSV-1".to_owned()],
            &["RUSTSEC-3".to_owned()],
            Some("error[vulnerability]"),
        );
        assert!(found.contains("boring-sys and tokio-boring 5.6.1"));
        assert!(found.contains("RUSTSEC-3"));
        assert!(found.contains("BoringSSL d3bf"));
        assert!(found.contains("OSV-1"));
        assert!(found.contains("error[vulnerability]"));
    }
}
