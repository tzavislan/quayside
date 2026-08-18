"""
Concatenate `scripts/collect/*.ps1` into the single shipped `scripts/inventory.ps1`.

The collector has two requirements that pull against each other. An operator has to be able to
copy *one* file onto a server and run it, with no module install and no folder structure — which
argues for a single script. And no file in this repository may exceed 600 executable lines, which
a complete IIS collector comfortably does — which argues for splitting it up.

Both are satisfied by keeping the source split by concern under `scripts/collect/` and generating
the single-file form. The generated file is committed so the repository stays usable without a
build step, and `tests/meta/test_inventory_bundle.py` fails if it drifts from its parts.

Ordering is by filename, and the numeric prefixes are load-bearing: `00-prologue.ps1` must come
first because `param()` is only valid as a script's first statement, and `90-main.ps1` must come
last because it calls the functions everything between them defines.

TAGS: tooling, inventory, powershell, packaging, build, drift-detection
LINKS:
- scripts/collect/ — the source parts this concatenates
- scripts/inventory.ps1 — the generated artifact, committed and shipped
- tests/meta/test_inventory_bundle.py — regenerates and fails on drift
- tools/codemap.py — the same generated-artifact pattern applied to documentation
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PARTS_DIRNAME = "collect"
OUTPUT_NAME = "inventory.ps1"

# Recognised by tests/meta/conventions.py, which exempts generated files from the line budget.
GENERATED_MARKER = "GENERATED FILE"

BANNER = f"""# =================================================================================================
# {GENERATED_MARKER} — do not edit.
#
# Assembled from scripts/collect/*.ps1 by tools/bundle_inventory.py.
# Edit the part that owns the function you care about, then run:
#
#     python tools/bundle_inventory.py --write
#
# tests/meta/test_inventory_bundle.py fails if this file and its parts disagree.
# =================================================================================================
"""


def find_repo_root(start: Path) -> Path:
    """
    Walk upwards from `start` until a directory containing `pyproject.toml` is found.

    TAGS: tooling, repository-layout
    """
    for candidate in (start, *start.parents):
        if (candidate / "pyproject.toml").is_file():
            return candidate
    raise FileNotFoundError(f"no pyproject.toml found at or above {start}")


def iter_parts(parts_dir: Path) -> list[Path]:
    """
    Return the collector parts in bundle order.

    TAGS: tooling, packaging, repository-layout
    """
    if not parts_dir.is_dir():
        raise FileNotFoundError(f"collector parts directory not found: {parts_dir}")

    parts = sorted(p for p in parts_dir.glob("*.ps1") if p.is_file())
    if not parts:
        raise FileNotFoundError(f"no .ps1 parts found in {parts_dir}")
    return parts


def strip_part_header(text: str, *, is_first: bool) -> str:
    """
    Remove a part's own `<# ... #>` header block from the bundled output.

    Each part carries a header block because rule 2 requires one, but repeating eight of them
    inside the shipped script would bury the real documentation under bookkeeping. The first
    part is exempt: its header *is* the script's documentation.

    TAGS: tooling, powershell, formatting, header-blocks
    """
    if is_first:
        return text

    stripped = text.lstrip()
    if not stripped.startswith("<#"):
        return text

    end = stripped.find("#>")
    if end == -1:
        return text
    return stripped[end + 2 :].lstrip("\n")


def render(repo_root: Path) -> str:
    """
    Build the full text of the bundled `scripts/inventory.ps1`.

    TAGS: tooling, inventory, packaging, powershell
    """
    parts = iter_parts(repo_root / "scripts" / PARTS_DIRNAME)
    chunks: list[str] = []

    for index, part in enumerate(parts):
        text = part.read_text(encoding="utf-8")
        body = strip_part_header(text, is_first=index == 0).rstrip("\n")

        if index == 0:
            # The banner sits after the documentation header so the header stays the first thing
            # a reader sees, and `param()` keeps its position as the first executable statement.
            header_end = body.find("#>")
            if header_end != -1:
                cut = header_end + 2
                body = body[:cut] + "\n\n" + BANNER + body[cut:].lstrip("\n")
        else:
            chunks.append(
                "\n# ---- from scripts/collect/" + part.name + " " + "-" * (60 - len(part.name))
            )

        chunks.append(body)

    return "\n".join(chunks).rstrip("\n") + "\n"


def main(argv: list[str] | None = None) -> int:
    """
    Print the bundled script, or write it with `--write`; `--check` verifies it is current.

    TAGS: tooling, entry-point, packaging
    """
    parser = argparse.ArgumentParser(description="Bundle the inventory collector parts.")
    parser.add_argument("--write", action="store_true", help="write scripts/inventory.ps1")
    parser.add_argument("--check", action="store_true", help="exit 1 if the bundle is stale")
    args = parser.parse_args(argv)

    repo_root = find_repo_root(Path(__file__).resolve().parent)
    content = render(repo_root)
    target = repo_root / "scripts" / OUTPUT_NAME

    if args.check:
        current = target.read_text(encoding="utf-8") if target.is_file() else ""
        if current != content:
            print("scripts/inventory.ps1 is stale; run: python tools/bundle_inventory.py --write")
            return 1
        print("scripts/inventory.ps1 is up to date.")
        return 0

    if args.write:
        target.write_text(content, encoding="utf-8")
        print(f"wrote {target.relative_to(repo_root).as_posix()} from {PARTS_DIRNAME}/")
        return 0

    sys.stdout.write(content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
