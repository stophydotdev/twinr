"""Stage Twinr's Rust release from the locked sources and verify its Cargo packages."""

import json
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
            text = replace_once(text, 'twinr-capture = { path = "../capture", version = "0.1.0" }', '')
        path.write_text(text)
    core = STAGE / "core"
    shutil.copytree(ROOT / "profiles", core / "profiles", ignore=shutil.ignore_patterns("*.capture.json", "*.md"))
    build = core / "build.rs"
    build.write_text(replace_once(build.read_text(), 'join("../../profiles")', 'join("profiles")'))


def main():
    source = pinned_sources()
    STAGE.mkdir(parents=True, exist_ok=True)
    for name in FORKS + LIBRARIES:
        if (STAGE / name).exists():
            shutil.rmtree(STAGE / name)
    dependencies = stage_forks(source)
    stage_libraries()
    workspace = (ROOT / "Cargo.toml").read_text().split("[workspace.package]", 1)[1]
    members = json.dumps(FORKS + LIBRARIES)
    (STAGE / "Cargo.toml").write_text(
        f'[workspace]\nmembers = {members}\nresolver = "3"\n'
        f'[workspace.dependencies]\n{dependencies}\n[workspace.package]{workspace}'
    )
    shutil.copyfile(ROOT / "Cargo.lock", STAGE / "Cargo.lock")
    cargo("package", "--workspace", "--registry", "crates-io", "--allow-dirty", cwd=STAGE)


if __name__ == "__main__":
    main()
