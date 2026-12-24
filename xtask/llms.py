"""Writes `llms-full.txt`: `llms.txt` and every page it links to. `--check` only compares."""

from __future__ import annotations

import posixpath
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = "https://raw.githubusercontent.com/stophydotdev/twinr/main/"
BLOB = "https://github.com/stophydotdev/twinr/blob/main/"
PAGE = re.compile(rf"\]\({re.escape(RAW)}([^)]+\.md)\)")
RELATIVE = re.compile(r"\]\((?!https?://|#)([^)]+)\)")


def page(path: str) -> str:
    """Read one page, with links that work outside the repository."""
    folder = posixpath.dirname(path)
    text = (ROOT / path).read_text(encoding="utf-8")
    return RELATIVE.sub(
        lambda link: f"]({BLOB}{posixpath.normpath(posixpath.join(folder, link[1]))})", text
    )


def full() -> str:
    """Join the map and its pages."""
    short = (ROOT / "llms.txt").read_text(encoding="utf-8")
    pages = [f"<!-- {path} -->\n\n{page(path)}" for path in PAGE.findall(short)]
    return "\n".join([short, *pages])


def main() -> int:
    """Write the file, or say that it is out of date."""
    target = ROOT / "llms-full.txt"
    if "--check" not in sys.argv:
        target.write_text(full(), encoding="utf-8", newline="\n")
        return 0
    if target.read_text(encoding="utf-8") == full():
        return 0
    sys.stderr.write("llms-full.txt is out of date: run python3 xtask/llms.py\n")
    return 1


if __name__ == "__main__":
    sys.exit(main())
