"""
Rule 5: every folder that holds content carries a README.md mapping what is in it.

Checked across `src/`, `tests/`, `docs/` and `scripts/`. A directory that
holds nothing but other directories is skipped — a pure waypoint has nothing to map — as are
generated trees such as `__pycache__` and `tests/_artifacts/`.

The filename is compared exactly rather than through `Path.is_file()`, because the Windows
filesystem would happily accept `readme.md` here and then fail the same check on a Linux
runner.

TAGS: meta-tests, folder-readmes, documentation, rule-5
LINKS:
- CODING_RULES.md — rule 5, and what a folder README is for
- tests/meta/conventions.py — iter_code_dirs decides which directories hold content
"""

from __future__ import annotations

from pathlib import Path

import pytest

from . import conventions

pytestmark = pytest.mark.meta

DOCUMENTED_TREES = ("src", "tests", "docs", "scripts")
README_NAME = "README.md"


def _has_readme(directory: Path) -> bool:
    """
    Report whether a directory contains a file named exactly `README.md`.

    TAGS: folder-readmes, filesystem, case-sensitivity
    """
    return any(entry.name == README_NAME and entry.is_file() for entry in directory.iterdir())


def _describe(missing: list[str]) -> str:
    """
    Render the directories without a README as a failure message.

    TAGS: reporting, failure-messages
    """
    return "\n".join(
        [
            f"{len(missing)} directory/directories have no README.md:",
            "",
            *(f"  {name}/" for name in missing),
            "",
            "Each one needs a README.md that maps its contents: what lives there, what each",
            "file is for, and how the pieces relate. It is a map, not a changelog.",
        ]
    )


def test_every_content_directory_has_a_readme(repo_root: Path) -> None:
    """
    Every directory holding files under the documented trees carries a README.md.

    TAGS: meta-tests, folder-readmes, rule-5
    """
    trees = [repo_root / name for name in DOCUMENTED_TREES if (repo_root / name).is_dir()]
    if not trees:
        pytest.skip(
            "none of these trees exist yet: " + ", ".join(f"{name}/" for name in DOCUMENTED_TREES)
        )

    missing: list[str] = []
    for tree in trees:
        for directory in conventions.iter_code_dirs(tree):
            if not _has_readme(directory):
                missing.append(directory.relative_to(repo_root).as_posix())

    assert not missing, _describe(sorted(missing))
