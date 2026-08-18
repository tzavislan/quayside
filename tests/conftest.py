"""
Session-wide pytest setup: headless Qt, repository discovery, and file inventories.

Importing this module has one side effect that cannot be deferred. It pins QT_QPA_PLATFORM to
"offscreen" at import time, before any test module is collected, because Qt reads that variable
once — when the platform plugin loads during the first QGuiApplication construction — and a GUI
test that imports PySide6 at module scope can reach that point before any fixture body runs. A
late `os.environ` write would be ignored and the suite would try to open a window on a machine
that has no display.

PySide6 is deliberately not imported here. The meta, unit and integration suites must run when
the GUI extra is absent, so Qt is imported only inside `tests/gui/`.

TAGS: pytest, fixtures, headless-qt, offscreen, test-infrastructure
LINKS:
- pyproject.toml — declares the `gui` and `meta` markers and the dev extra these fixtures assume
- tests/meta/conventions.py — supplies the discovery used by the file-inventory fixtures
- tests/gui/README.md — the only suite that imports Qt, and the consumer of artifacts_dir
- tests/README.md — how the four suites relate to one another
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Set before anything else in the suite can import Qt. `setdefault` rather than a plain
# assignment so a developer who exports QT_QPA_PLATFORM=windows to watch a test run keeps
# control of their own machine.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

# The offscreen platform builds its font database from QT_QPA_FONTDIR and nothing else. On Windows
# that variable is unset, so the database comes up with zero families and every glyph in a captured
# screenshot renders as an empty box — the layout is reviewable, but not a word of it is. Pointing
# it at the system fonts costs nothing and makes the artifacts worth looking at.
#
# It belongs here rather than in a GUI test module for the same reason the platform pin does: Qt
# builds the font database once, during the first QApplication construction, and a value set inside
# one test module only applies to sessions that happen to collect that module.
_SYSTEM_FONT_DIR = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
if _SYSTEM_FONT_DIR.is_dir():
    os.environ.setdefault("QT_QPA_FONTDIR", str(_SYSTEM_FONT_DIR))

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import pytest  # noqa: E402
from meta import conventions  # noqa: E402


def _find_repo_root(start: Path) -> Path:
    """
    Walk up from `start` to the directory that holds pyproject.toml.

    TAGS: repository-layout, discovery
    """
    for candidate in (start, *start.parents):
        if (candidate / "pyproject.toml").is_file():
            return candidate
    raise RuntimeError(f"no pyproject.toml found at or above {start}")


REPO_ROOT = _find_repo_root(TESTS_DIR)


@pytest.fixture(scope="session")
def repo_root() -> Path:
    """
    The repository root: the directory containing pyproject.toml.

    Resolved once at import time by walking up from this file, so the suite behaves the same
    whether pytest is invoked from the root, from `tests/`, or through an installed package.

    TAGS: fixtures, repository-layout
    """
    return REPO_ROOT


@pytest.fixture(scope="session")
def python_files(repo_root: Path) -> list[Path]:
    """
    Every `.py` file in the repository, excluding build output and virtual environments.

    TAGS: fixtures, discovery, python
    """
    return list(conventions.iter_python_files(repo_root))


@pytest.fixture(scope="session")
def powershell_files(repo_root: Path) -> list[Path]:
    """
    Every `.ps1` and `.psm1` file in the repository.

    TAGS: fixtures, discovery, powershell
    """
    return list(conventions.iter_powershell_files(repo_root))


@pytest.fixture(scope="session")
def source_files(repo_root: Path) -> list[Path]:
    """
    Every source file the coding rules apply to, Python and PowerShell together.

    TAGS: fixtures, discovery
    """
    return list(conventions.iter_source_files(repo_root))


@pytest.fixture(scope="session")
def artifacts_dir(repo_root: Path) -> Path:
    """
    A directory for screenshots and other files a test produces for a human to look at.

    Created when first requested rather than at collection, so a run that never takes a
    screenshot leaves no empty directory behind. The path is gitignored.

    TAGS: fixtures, screenshots, artifacts
    LINKS:
    - .gitignore — keeps tests/_artifacts/ out of version control
    """
    path = repo_root / "tests" / "_artifacts"
    path.mkdir(parents=True, exist_ok=True)
    return path
