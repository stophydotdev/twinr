"""Stage twinr's two crates from the locked sources and verify their Cargo packages.

twinr-boring-sys has a version of its own, so a twinr release need not build BoringSSL again.
When crates.io has that version already it is left out of the stage: twinr takes it from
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
CRATES = ("twinr-boring-sys", "twinr")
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


def stage(meta):
    for name in CRATES:
        directory = STAGE / name
        shutil.copytree(ROOT / "crates" / name, directory, ignore=without_corpus)
        shutil.copyfile(ROOT / "LICENSE", directory / "LICENSE")
        path = directory / "Cargo.toml"
        text = replace_once(path.read_text(), "publish = false", 'publish = ["crates-io"]')
        if name == "twinr":
            (directory / notices.NAME).write_text(notices.notices(meta, (name,)))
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


def published_from_stage(name, version):
    """Whether crates.io's `name` `version` was packaged from the crate as staged."""
    return same_as_stage(published_files(name, version), packaged_files(name), STAGE / name)


def write_workspace(members, workspace):
    (STAGE / "Cargo.toml").write_text(
        f'[workspace]\nmembers = {json.dumps(members)}\nresolver = "3"\n'
        f'[workspace.package]{workspace}'
    )
    shutil.copyfile(ROOT / "Cargo.lock", STAGE / "Cargo.lock")


def staged_version(name, workspace_version):
    version = tomllib.loads((STAGE / name / "Cargo.toml").read_text())["package"]["version"]
    return workspace_version if isinstance(version, dict) else version


def main():
    STAGE.mkdir(parents=True, exist_ok=True)
    for name in CRATES:
        if (STAGE / name).exists():
            shutil.rmtree(STAGE / name)
    stage(notices.metadata())
    workspace = (ROOT / "Cargo.toml").read_text().split("[workspace.package]", 1)[1]
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    write_workspace(list(CRATES), workspace)
    new = []
    for name in CRATES:
        crate_version = staged_version(name, version)
        on_index = on_crates_io(name, crate_version)
        if on_index and name != "twinr" and not published_from_stage(name, crate_version):
            raise SystemExit(f"crates.io has {name} {crate_version} from other sources than these: bump its version in Cargo.toml")
        print(f"{name} {crate_version}: {'on crates.io, not published again' if on_index else 'new'}", flush=True)
        if on_index:
            shutil.rmtree(STAGE / name)
        else:
            new.append(name)
    if not new:
        raise SystemExit("every crate of this version is on crates.io already")
    if new == ["twinr"]:
        manifest = STAGE / "twinr" / "Cargo.toml"
        manifest.write_text(replace_once(manifest.read_text(), 'path = "../twinr-boring-sys", ', ""))
    write_workspace(new, workspace)
    cargo("package", "--workspace", "--registry", "crates-io", "--allow-dirty", cwd=STAGE)


if __name__ == "__main__":
    main()
