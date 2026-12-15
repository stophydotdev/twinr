"""Stage Twinr's Rust release from the locked sources and verify its Cargo packages.

A crate whose version crates.io already has, such as the patched `boring` crates whose version
follows BoringSSL's, is left out of the stage: the crates depending on it take that version from
crates.io, and `cargo publish --workspace` publishes only what is new. `--all` stages every crate
whatever crates.io has, as a pull request or `main` checks that each still packages.
"""

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
import re
import shutil
import subprocess
import tomllib


ROOT = Path(__file__).resolve().parents[1]
STAGE = ROOT / "target" / "registry-release"
FORKS = ("boring-sys", "boring", "tokio-boring")
LIBRARIES = ("h2", "tls", "core")
# Third-party pages the verdict tests are scored on; they stay in the repository, never in a crate.
CORPUS = ROOT / "crates" / "core" / "fixtures" / "pages"


def without_corpus(folder, names):
    return [CORPUS.name] if Path(folder) == CORPUS.parent and CORPUS.name in names else []


def cargo(*args, cwd=ROOT):
    subprocess.run(["cargo", *args], cwd=cwd, check=True)


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"expected exactly one {old!r}")
    return text.replace(old, new)


def pinned_sources():
    cargo("xtask", "boringssl")
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT
    ))
    packages = [item for item in metadata["packages"] if item["name"] in FORKS]
    sources = {Path(item["manifest_path"]).parents[1] for item in packages}
    if len(packages) != len(FORKS) or len(sources) != 1:
        raise ValueError("expected one locked TLS checkout")
    source = sources.pop()
    revision = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["dependencies"]["boring"]["rev"]
    if not all((item["source"] or "").endswith("#" + revision) for item in packages):
        raise ValueError("unexpected TLS dependency revision")
    return source


def stage_forks(source):
    manifest = (source / "Cargo.toml").read_text()
    package = tomllib.loads(manifest)["workspace"]["package"]
    dependencies = manifest.split("[workspace.dependencies]", 1)[1]
    for name in FORKS:
        directory = STAGE / name
        shutil.copytree(source / name, directory)
        path = directory / "Cargo.toml"
        text = path.read_text().split("[dev-dependencies]", 1)[0]
        text = replace_once(text, f'name = "{name}"', f'name = "twinr-{name}"')
        for key in ("version", "rust-version", "edition"):
            text = re.sub(rf"^{key} = \{{ workspace = true \}}$", f'{key} = "{package[key]}"', text, flags=re.M)
        text = text.replace("https://docs.rs/" + name, "https://docs.rs/twinr-" + name)
        path.write_text(text)
        dependencies = re.sub(
            rf"^{name} = .*", f'{name} = {{ package = "twinr-{name}", path = "{name}", version = "={package["version"]}" }}',
            dependencies, flags=re.M,
        )
    return dependencies


def stage_libraries():
    for name in LIBRARIES:
        directory = STAGE / name
        shutil.copytree(ROOT / "crates" / name, directory, ignore=without_corpus)
        shutil.copyfile(ROOT / "LICENSE", directory / "LICENSE")
        path = directory / "Cargo.toml"
        text = replace_once(path.read_text(), "publish = false", 'publish = ["crates-io"]')
        if name == "core":
            text, dropped = re.subn(r'^twinr-capture = \{ path = "\.\./capture", version = "[^"]+" \}$', "", text, flags=re.M)
            if dropped != 1:
                raise ValueError("expected exactly one twinr-capture dev-dependency")
        path.write_text(text)
    core = STAGE / "core"
    shutil.copytree(ROOT / "profiles", core / "profiles", ignore=shutil.ignore_patterns("*.capture.json", "*.md"))
    build = core / "build.rs"
    build.write_text(replace_once(build.read_text(), 'join("../../profiles")', 'join("profiles")'))


def index_path(name):
    """`name`'s path in the crates.io sparse index."""
    if len(name) <= 2:
        return f"{len(name)}/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


def on_crates_io(name, version):
    """Whether crates.io's index lists `version` of `name`."""
    url = f"https://index.crates.io/{index_path(name)}"
    request = urllib.request.Request(url, headers={"User-Agent": "twinr-release"})
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            lines = answer.read().decode().splitlines()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise
    return any(json.loads(line)["vers"] == version for line in lines if line)


def staged_version(folder, workspace_version):
    package = tomllib.loads((STAGE / folder / "Cargo.toml").read_text())["package"]
    version = package["version"]
    return package["name"], workspace_version if isinstance(version, dict) else version


def main():
    source = pinned_sources()
    STAGE.mkdir(parents=True, exist_ok=True)
    for name in FORKS + LIBRARIES:
        if (STAGE / name).exists():
            shutil.rmtree(STAGE / name)
    dependencies = stage_forks(source)
    stage_libraries()
    workspace = (ROOT / "Cargo.toml").read_text().split("[workspace.package]", 1)[1]
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    new, published = [], []
    for folder in FORKS + LIBRARIES:
        name, crate_version = staged_version(folder, version)
        on_index = "--all" not in sys.argv[1:] and on_crates_io(name, crate_version)
        (published if on_index else new).append(folder)
        print(f"{name} {crate_version}: {'on crates.io, not published again' if on_index else 'new'}", flush=True)
    if not new:
        raise SystemExit("every crate of this version is on crates.io already")
    for folder in published:
        shutil.rmtree(STAGE / folder)
        dependencies = re.sub(rf'^({folder} = \{{ package = "[^"]+"), path = "{folder}",', r"\1,", dependencies, flags=re.M)
        for dependent in new:
            manifest = STAGE / dependent / "Cargo.toml"
            manifest.write_text(re.sub(rf'path = "\.\./{folder}", ', "", manifest.read_text()))
    (STAGE / "Cargo.toml").write_text(
        f'[workspace]\nmembers = {json.dumps(new)}\nresolver = "3"\n'
        f'[workspace.dependencies]\n{dependencies}\n[workspace.package]{workspace}'
    )
    shutil.copyfile(ROOT / "Cargo.lock", STAGE / "Cargo.lock")
    cargo("package", "--workspace", "--registry", "crates-io", "--allow-dirty", cwd=STAGE)


if __name__ == "__main__":
    main()
