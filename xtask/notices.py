"""Write the THIRD_PARTY_NOTICES twinr's packages ship: the licence of every crate the shipped
libraries link, BoringSSL's LICENSE, and the profile provenance in the repository's file.

    python3 xtask/notices.py OUT...           write the notices to each OUT
    python3 xtask/notices.py --npm DIR...     and into each npm package DIR, listed in its `files`

The notices run to hundreds of kilobytes, over the repository's file-size limit, so they are
generated when packaging and never committed. `cargo xtask ci` runs it, so a linked crate
without a licence file, or a BoringSSL archive off its pinned hash, fails the gates.
"""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
NAME = "THIRD_PARTY_NOTICES"
SHIPPED = ("twinr", "twinr-node", "twinr-python")
LICENCE_FILE = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense)", re.I)
# C sources a -sys crate compiles in, whose licence sits beside them rather than at the crate root.
VENDORED = {"libmimalloc-sys": ("c_src/mimalloc/LICENSE",)}
# Crates published without a licence file, by repository, take its LICENSE, copied into
# xtask/licences/: napi-rs's from its main branch, the Dropbox one from alloc-no-stdlib 2.0.4.
REPOSITORY_LICENCES = {
    "https://github.com/napi-rs/napi-rs": "napi-rs.LICENSE",
    "https://github.com/dropbox/rust-alloc-no-stdlib": "rust-alloc-no-stdlib.LICENSE",
}
# boring-sys builds the BoringSSL tree of this crates.io archive; build/fetch.rs, beside its
# Cargo.toml in a git checkout and in a crates.io package alike, pins its hash.
BORINGSSL_FETCH = "build/fetch.rs"
RULE = "=" * 100


def metadata():
    return json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT
    ))


def linked(meta, roots):
    """The packages `roots` link into their binaries: normal dependencies, followed through
    everything but proc macros, which run in the compiler and are never linked."""
    packages = {item["id"]: item for item in meta["packages"]}
    nodes = {node["id"]: node for node in meta["resolve"]["nodes"]}
    members = set(meta["workspace_members"])
    queue = [id for id in members if packages[id]["name"] in roots]
    seen = set(queue)
    while queue:
        for dep in nodes[queue.pop()]["deps"]:
            normal = any(kind["kind"] is None for kind in dep["dep_kinds"])
            macro = any("proc-macro" in target["kind"] for target in packages[dep["pkg"]]["targets"])
            if normal and not macro and dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                queue.append(dep["pkg"])
    return sorted(
        (packages[id] for id in seen - members),
        key=lambda item: (item["name"], item["version"]),
    )


def licence_files(package):
    directory = Path(package["manifest_path"]).parent
    found = sorted(path for path in directory.iterdir() if path.is_file() and LICENCE_FILE.match(path.name))
    if package.get("license_file"):
        found.append(directory / package["license_file"])
    found += [directory / extra for extra in VENDORED.get(package["name"], ())]
    unique = {path.resolve(): path for path in found if path.is_file()}
    files = [(path.relative_to(directory).as_posix(), path.read_text(errors="replace")) for path in unique.values()]
    upstream = REPOSITORY_LICENCES.get(package.get("repository") or "")
    if not files and upstream:
        files = [(f"its repository's LICENSE, {package['repository']}", (ROOT / "xtask" / "licences" / upstream).read_text())]
    return files


def boringssl_fetch(manifest_path):
    """The build script of the boring-sys whose `Cargo.toml` is `manifest_path` that pins
    BoringSSL's archive."""
    return Path(manifest_path).parent / BORINGSSL_FETCH


def boringssl_licence(meta):
    """BoringSSL's LICENSE from the archive boring-sys builds, checked against the SHA-256 its
    build script pins."""
    boring = next(item for item in meta["packages"] if item["name"] == "boring-sys")
    fetch = boringssl_fetch(boring["manifest_path"]).read_text()
    pinned = {key: re.search(rf'const {key}: &str = "([^"]+)";', fetch).group(1) for key in ("ARCHIVE_URL", "ARCHIVE_SHA256", "TREE")}
    cache = ROOT / "target" / "notices" / pinned["ARCHIVE_URL"].rsplit("/", 1)[1]
    archive = cache.read_bytes() if cache.is_file() else b""
    if hashlib.sha256(archive).hexdigest() != pinned["ARCHIVE_SHA256"]:
        request = urllib.request.Request(pinned["ARCHIVE_URL"], headers={"User-Agent": "twinr-notices"})
        with urllib.request.urlopen(request, timeout=60) as answer:
            archive = answer.read()
        if hashlib.sha256(archive).hexdigest() != pinned["ARCHIVE_SHA256"]:
            raise SystemExit(f"{pinned['ARCHIVE_URL']} does not match the SHA-256 {BORINGSSL_FETCH} pins")
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_bytes(archive)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tree:
        return tree.extractfile(f"{pinned['TREE']}/LICENSE").read().decode()


def notices(meta, roots=SHIPPED):
    """The notices for what `roots` link: each distinct licence text once, under the packages
    that ship it, after BoringSSL's."""
    packages = linked(meta, roots)
    missing = [item["name"] for item in packages if not licence_files(item)]
    if missing:
        raise SystemExit(f"no licence file in {', '.join(missing)}: add its path to VENDORED")
    texts = {}
    for item in packages:
        for name, text in licence_files(item):
            texts.setdefault(text.strip(), []).append(f"{item['name']} {item['version']} ({name})")
    listing = "\n".join(f"{item['name']} {item['version']}: {item['license'] or 'see its licence file'}" for item in packages)
    sections = [
        "Third-party notices\n\ntwinr links the Rust crates listed below; boring-sys builds BoringSSL in. Their\n"
        "licences follow, BoringSSL's first, then each distinct text once under the packages that\n"
        f"ship it, then the projects twinr's profiles are checked against.\n\n{listing}",
    ]
    if any(item["name"] == "boring-sys" for item in packages):
        sections.append(f"BoringSSL, built by boring-sys from its pinned source tree: LICENSE\n\n{boringssl_licence(meta).strip()}")
    sections += ["\n".join(owners) + "\n\n" + text for text, owners in sorted(texts.items(), key=lambda pair: pair[1][0])]
    sections.append((ROOT / NAME).read_text().strip())
    return f"\n\n{RULE}\n\n".join(sections) + "\n"


def list_in_npm_files(directory):
    manifest = directory / "package.json"
    package = json.loads(manifest.read_text())
    if NAME not in package.setdefault("files", []):
        package["files"].append(NAME)
        manifest.write_text(json.dumps(package, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("out", nargs="*", type=Path, help="a file to write the notices to")
    parser.add_argument("--npm", nargs="*", type=Path, default=[], help="an npm package directory")
    args = parser.parse_args()
    if not args.out and not args.npm:
        parser.error("name an OUT or an --npm directory")
    text = notices(metadata())
    for path in args.out + [directory / NAME for directory in args.npm]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        print(f"wrote {path}: {len(text):,} bytes", file=sys.stderr)
    for directory in args.npm:
        list_in_npm_files(directory)


if __name__ == "__main__":
    main()
