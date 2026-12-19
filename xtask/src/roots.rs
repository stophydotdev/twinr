//! `cargo xtask roots [commit]` writes the Chrome Root Store into `crates/twinr-tls/roots/`: one DER
//! file per root Chrome trusts for TLS, named for its SHA-256, and `chrome.json`, the Chromium
//! commit, Chrome version and file hashes it came from. Without a commit it fetches the one
//! `chrome.json` records again and checks each file against the git blob hash recorded there;
//! with one it takes the hashes from that commit's tree. Either way each download must hash, as
//! `git hash-object` does, to its blob, so nothing but the commit's bytes is written.

mod store;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use crate::Problems;

const CHROMIUM: &str = "https://chromium.googlesource.com/chromium/src/+";
const STORE: &str = "net/data/ssl/chrome_root_store";
const ROOTS: &str = "crates/twinr-tls/roots";
const MANIFEST: &str = "crates/twinr-tls/roots/chrome.json";
const CERTS: &str = "root_store.certs";
const TEXTPROTO: &str = "root_store.textproto";

pub(crate) fn run(args: &[String]) -> Result<(), Problems> {
    write(args.first().map(String::as_str)).map_err(|problem| vec![problem])
}

fn write(commit: Option<&str>) -> Result<(), String> {
    let (commit, blobs) = match commit {
        Some(commit) => (commit.to_owned(), listed_blobs(commit)?),
        None => recorded()?,
    };
    let blob = |name: &str| {
        blobs
            .get(name)
            .cloned()
            .ok_or(format!("no blob for {name}"))
    };
    let certs = fetch(&commit, &format!("{STORE}/{CERTS}"), Some(&blob(CERTS)?))?;
    let textproto = fetch(
        &commit,
        &format!("{STORE}/{TEXTPROTO}"),
        Some(&blob(TEXTPROTO)?),
    )?;
    let version_file =
        String::from_utf8_lossy(&fetch(&commit, "chrome/VERSION", None)?).into_owned();
    let version = store::version(&version_file).ok_or("chrome/VERSION is not MAJOR=..")?;
    let trusted = store::trusted(&String::from_utf8_lossy(&textproto), &version)?;
    let certificates = store::certificates(&String::from_utf8_lossy(&certs))?;
    for stale in fs::read_dir(ROOTS).into_iter().flatten().flatten() {
        if stale
            .path()
            .extension()
            .is_some_and(|extension| extension == "der")
        {
            fs::remove_file(stale.path()).map_err(|error| format!("{ROOTS}: {error}"))?;
        }
    }
    fs::create_dir_all(ROOTS).map_err(|error| format!("{ROOTS}: {error}"))?;
    let mut logged_before = BTreeMap::new();
    for root in &trusted {
        let der =
            (certificates.get(&root.sha256)).ok_or(format!("{CERTS} lacks {}", root.sha256))?;
        let path = format!("{ROOTS}/{}.der", root.sha256);
        fs::write(&path, der).map_err(|error| format!("{path}: {error}"))?;
        if let Some(seconds) = root.logged_before {
            logged_before.insert(root.sha256.clone(), seconds);
        }
    }
    let dotted: Vec<String> = version.iter().map(u32::to_string).collect();
    let manifest = json!({
        "chromium": commit,
        "version": dotted.join("."),
        "blobs": blobs,
        "roots": trusted.len(),
        "logged_before": logged_before,
    });
    let text = serde_json::to_string_pretty(&manifest).map_err(|error| error.to_string())?;
    fs::write(MANIFEST, text + "\n").map_err(|error| format!("{MANIFEST}: {error}"))
}

/// The commit and blob hashes `chrome.json` records.
fn recorded() -> Result<(String, BTreeMap<String, String>), String> {
    let text = fs::read_to_string(MANIFEST).map_err(|error| format!("{MANIFEST}: {error}"))?;
    let manifest: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
    let commit =
        (manifest.get("chromium").and_then(Value::as_str)).ok_or("chrome.json has no chromium")?;
    let blobs = serde_json::from_value(manifest.get("blobs").cloned().unwrap_or_default())
        .map_err(|error| error.to_string())?;
    Ok((commit.to_owned(), blobs))
}

/// The blob hash of each file in the root store's folder at `commit`.
fn listed_blobs(commit: &str) -> Result<BTreeMap<String, String>, String> {
    let url = format!("{CHROMIUM}/{commit}/{STORE}?format=JSON");
    let body = String::from_utf8_lossy(&curl(&url)?).into_owned();
    let tree: Value = serde_json::from_str(body.trim_start_matches(")]}'"))
        .map_err(|error| format!("{url}: {error}"))?;
    let entries =
        (tree.get("entries").and_then(Value::as_array)).ok_or(format!("{url}: no entries"))?;
    let blob = |entry: &Value| {
        Some((
            entry.get("name")?.as_str()?.to_owned(),
            entry.get("id")?.as_str()?.to_owned(),
        ))
    };
    let all: BTreeMap<String, String> = entries.iter().filter_map(blob).collect();
    Ok(all
        .into_iter()
        .filter(|(name, _)| [CERTS, TEXTPROTO].contains(&name.as_str()))
        .collect())
}

/// `path` at `commit`, checked against `blob` when one is given.
fn fetch(commit: &str, path: &str, blob: Option<&str>) -> Result<Vec<u8>, String> {
    let url = format!("{CHROMIUM}/{commit}/{path}?format=TEXT");
    let encoded = String::from_utf8_lossy(&curl(&url)?).into_owned();
    let bytes = store::base64(&encoded).ok_or(format!("{url}: not base64"))?;
    match blob {
        Some(blob) if git_blob(&bytes)? != blob => Err(format!("{path} does not hash to {blob}")),
        _ => Ok(bytes),
    }
}

fn curl(url: &str) -> Result<Vec<u8>, String> {
    let fetched = Command::new("curl")
        .args(["-fsS", "--retry", "3", url])
        .output();
    let fetched = fetched.map_err(|error| format!("curl: {error}"))?;
    if !fetched.status.success() {
        return Err(format!(
            "curl {url}: {}",
            String::from_utf8_lossy(&fetched.stderr)
        ));
    }
    Ok(fetched.stdout)
}

/// The hash `git hash-object` gives `bytes`.
fn git_blob(bytes: &[u8]) -> Result<String, String> {
    let mut git = Command::new("git")
        .args(["hash-object", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("git: {error}"))?;
    git.stdin
        .take()
        .ok_or("git: no stdin")?
        .write_all(bytes)
        .map_err(|error| error.to_string())?;
    let output = git
        .wait_with_output()
        .map_err(|error| format!("git: {error}"))?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}
