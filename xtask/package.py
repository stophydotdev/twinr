"""Stage Twinr's Rust release from the locked sources and verify its Cargo packages.

A crate whose version crates.io already has, such as the patched `boring` crates whose version
follows BoringSSL's, is left out of the stage: the crates depending on it take that version from
crates.io, and `cargo publish --workspace` publishes only what is new.
"""

import io
import json
import tarfile
import urllib.error
import urllib.request
from pathlib import Path
import re
import shutil
import subprocess
import tomllib

import notices


ROOT = Path(__file__).resolve().parents[1]
STAGE = ROOT / "target" / "registry-release"
FORKS = ("boring-sys", "boring", "tokio-boring")
LIBRARIES = ("twinr-h2", "twinr-tls", "twinr")
# Third-party pages the verdict tests are scored on; they stay in the repository, never in a crate.
CORPUS = ROOT / "crates" / "twinr" / "fixtures" / "pages"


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
    meta = notices.metadata()
    for name in LIBRARIES:
        directory = STAGE / name
        shutil.copytree(ROOT / "crates" / name, directory, ignore=without_corpus)
        shutil.copyfile(ROOT / "LICENSE", directory / "LICENSE")
        (directory / notices.NAME).write_text(notices.notices(meta, (name,)))
        path = directory / "Cargo.toml"
        text = replace_once(path.read_text(), "publish = false", 'publish = ["crates-io"]')
        if name == "twinr":
            text, dropped = re.subn(r'^twinr-capture = \{ path = "\.\./twinr-capture", version = "[^"]+" \}$', "", text, flags=re.M)
            if dropped != 1:
                raise ValueError("expected exactly one twinr-capture dev-dependency")
        path.write_text(text)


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


def published_files(name, version):
    """The files in crates.io's `name` `version` crate, by path inside the crate."""
    url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    request = urllib.request.Request(url, headers={"User-Agent": "twinr-release"})
    with urllib.request.urlopen(request, timeout=60) as answer:
        crate = tarfile.open(fileobj=io.BytesIO(answer.read()), mode="r:gz")
    return {
        member.name.split("/", 1)[1]: crate.extractfile(member).read()
        for member in crate.getmembers() if member.isfile()
    }


# Files Cargo writes into a crate itself, so they never match a staged file byte for byte.
GENERATED = {"Cargo.toml", "Cargo.lock", ".cargo_vcs_info.json"}


def packaged_files(name):
    """The files `cargo package` would put in the staged crate `name`, by path inside it."""
    listed = subprocess.check_output(["cargo", "package", "--list", "--allow-dirty", "-p", name], cwd=STAGE, text=True)
    return set(listed.split())


def same_as_stage(published, packaged, staged):
    """Whether `published`, a crate's files by path, holds exactly the files in `packaged` and
    each byte for byte as in the folder `staged`: a staged file the crate lacks counts as a
    difference too. Its `Cargo.toml.orig` is the staged `Cargo.toml`; Cargo writes
    [`GENERATED`] itself."""
    held = {path for path in published if path not in GENERATED}
    if held != {path for path in packaged if path not in GENERATED}:
        return False
    source = {path: "Cargo.toml" if path == "Cargo.toml.orig" else path for path in held}
    return all((staged / source[path]).is_file() and (staged / source[path]).read_bytes() == published[path] for path in held)


def published_from_stage(folder, name, version):
    """Whether crates.io's `name` `version` was packaged from the fork as staged in `folder`."""
    return same_as_stage(published_files(name, version), packaged_files(name), STAGE / folder)


def write_workspace(members, dependencies, workspace):
    (STAGE / "Cargo.toml").write_text(
        f'[workspace]\nmembers = {json.dumps(members)}\nresolver = "3"\n'
        f'[workspace.dependencies]\n{dependencies}\n[workspace.package]{workspace}'
    )
    shutil.copyfile(ROOT / "Cargo.lock", STAGE / "Cargo.lock")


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
    write_workspace(list(FORKS + LIBRARIES), dependencies, workspace)
    new, published = [], []
    for folder in FORKS + LIBRARIES:
        name, crate_version = staged_version(folder, version)
        on_index = on_crates_io(name, crate_version)
        if on_index and folder in FORKS and not published_from_stage(folder, name, crate_version):
            raise SystemExit(
                f"crates.io has {name} {crate_version} from other sources than the pinned rev: "
                "bump the fork's version on the vendor/boring-5.6.1 branch and the rev in Cargo.toml"
            )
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
    write_workspace(new, dependencies, workspace)
    cargo("package", "--workspace", "--registry", "crates-io", "--allow-dirty", cwd=STAGE)


if __name__ == "__main__":
    main()
