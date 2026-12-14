/// The browsers and operating systems twinr bundles: each folder in `profiles/` is a browser,
/// and its `os.json` keys and `<major>.<os>.json` files name the operating systems. Both
/// packages' `build.rs` include this file and tell cargo to rerun when `profiles/` changes.
fn catalog() -> Result<(BTreeSet<String>, BTreeSet<String>), Box<dyn Error>> {
    let manifest = std::env::var("CARGO_MANIFEST_DIR")?;
    let root = Path::new(&manifest).join("../../profiles");
    println!("cargo::rerun-if-changed={}", root.display());
    let mut browsers = BTreeSet::new();
    let mut systems = BTreeSet::new();
    for entry in fs::read_dir(&root)? {
        let directory = entry?.path();
        let Some(browser) = directory.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if directory.is_dir() {
            browsers.insert(browser.to_owned());
            let os_values = fs::read_to_string(directory.join("os.json"))?;
            let named: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(&os_values)?;
            systems.extend(named.into_iter().map(|(os, _)| os));
            systems.extend(per_version_systems(&directory)?);
        }
    }
    Ok((browsers, systems))
}

/// The operating systems of the `<major>.<os>.json` files in a browser's folder, whose values only
/// some versions have.
fn per_version_systems(directory: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    let mut systems = Vec::new();
    for file in fs::read_dir(directory)? {
        let name = file?.file_name().to_string_lossy().into_owned();
        let Some((major, os)) = name
            .strip_suffix(".json")
            .and_then(|stem| stem.split_once('.'))
        else {
            continue;
        };
        let is_os = os != "capture" && os.bytes().all(|byte| byte.is_ascii_lowercase());
        if is_os && major.parse::<u16>().is_ok() {
            systems.push(os.to_owned());
        }
    }
    Ok(systems)
}
