"""
Build a standalone Windows executable, for handing quayside to someone without a Python setup.

The output is **not** committed, and that is deliberate. A binary in a source repository is an
opaque ~50 MB artefact nobody can review, it goes stale against the code beside it, and a public
repository is the worst place to ask people to trust one. `quayside.cmd` covers double-click
launching for anyone with the source; this exists for the case where the source is not an option.

`--onedir`, never `--onefile`. A one-file build unpacks itself into %TEMP% on every launch, which
antivirus heuristics reliably flag — a serious problem for a tool people run on machines that
administer production servers. It is also what keeps the LGPL obligation on PySide6 simple: the Qt
libraries sit beside the executable as replaceable files, which is exactly what the licence asks.

TAGS: tooling, packaging, distribution, pyinstaller, lgpl, windows
LINKS:
- quayside.cmd — the launcher for anyone who has the source; the normal path
- NOTICE.md — the LGPL obligation this build style satisfies
- docs/quickstart.md — installation from source, which needs none of this
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

DIST_NAME = "quayside"


def find_repo_root(start: Path) -> Path:
    """
    Walk upwards until a directory containing `pyproject.toml` is found.

    TAGS: tooling, repository-layout
    """
    for candidate in (start, *start.parents):
        if (candidate / "pyproject.toml").is_file():
            return candidate
    raise FileNotFoundError(f"no pyproject.toml at or above {start}")


def build(repo_root: Path, *, clean: bool) -> int:
    """
    Run PyInstaller and report where the result landed.

    TAGS: tooling, packaging, pyinstaller
    """
    dist = repo_root / "dist"
    work = repo_root / "build"
    if clean:
        for directory in (dist, work):
            shutil.rmtree(directory, ignore_errors=True)

    command = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--onedir",
        "--windowed",
        "--name", DIST_NAME,
        "--distpath", str(dist),
        "--workpath", str(work),
        "--specpath", str(work),
        str(repo_root / "src" / "quayside" / "__main__.py"),
    ]

    print("Building with:", " ".join(command[2:]), "\n")
    completed = subprocess.run(command, cwd=repo_root, check=False)
    if completed.returncode != 0:
        print("\nPyInstaller failed. Install it with: uv add --dev pyinstaller")
        return completed.returncode

    target = dist / DIST_NAME / f"{DIST_NAME}.exe"
    print(f"\nBuilt {target}")
    print(
        "\nShip the whole "
        f"{(dist / DIST_NAME).name}\ folder, not the .exe alone — the Qt libraries beside it are\n"
        "part of the application, and keeping them replaceable is what satisfies the LGPL."
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    """
    Entry point.

    TAGS: tooling, entry-point, packaging
    """
    parser = argparse.ArgumentParser(description="Build a standalone quayside executable.")
    parser.add_argument("--keep", action="store_true", help="do not clear dist/ and build/ first")
    args = parser.parse_args(argv)
    return build(find_repo_root(Path(__file__).resolve().parent), clean=not args.keep)


if __name__ == "__main__":
    raise SystemExit(main())
