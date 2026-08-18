"""
`docs/codemap.md` is generated, so it must match the tree it claims to describe.

A stale index is worse than a missing one: it is trusted, and it sends the next reader to a file
that moved or no longer exists. This test regenerates the map from the current source tree and
fails when the committed copy differs, which makes updating it part of the change that renamed
the module rather than a chore for later.

TAGS: meta-tests, codemap, module-index, documentation, drift-detection
LINKS:
- tools/codemap.py — the generator this drives; the assertion is that its output is committed
- docs/codemap.md — the artifact under test
- tests/meta/conventions.py — the header parser both this test and the generator rely on
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

pytestmark = pytest.mark.meta

REGENERATE_HINT = "Run: python tools/codemap.py --write"


def _load_generator(repo_root: Path) -> ModuleType:
    """
    Import `tools/codemap.py` by path.

    `tools/` is not an installed package, so the generator is loaded the same way it loads the
    conventions module — explicitly, by file location.

    TAGS: meta-tests, imports, importlib
    """
    module_path = repo_root / "tools" / "codemap.py"
    if not module_path.is_file():
        pytest.skip(f"{module_path} does not exist yet")

    module_name = "_test_codemap_generator"
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        pytest.fail(f"could not build an import spec for {module_path}")

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def test_codemap_is_current(repo_root: Path) -> None:
    """
    The committed `docs/codemap.md` matches what the generator produces right now.

    TAGS: meta-tests, codemap, drift-detection
    """
    generator = _load_generator(repo_root)
    target = repo_root / "docs" / "codemap.md"

    if not target.is_file():
        pytest.fail(f"docs/codemap.md is missing. {REGENERATE_HINT}")

    conventions = generator.load_conventions(repo_root)
    expected = generator.render(repo_root, conventions)
    actual = target.read_text(encoding="utf-8")

    if actual == expected:
        return

    expected_rows = {line for line in expected.splitlines() if line.startswith("| `")}
    actual_rows = {line for line in actual.splitlines() if line.startswith("| `")}

    missing = sorted(expected_rows - actual_rows)
    stale = sorted(actual_rows - expected_rows)

    detail: list[str] = [f"docs/codemap.md is out of date. {REGENERATE_HINT}"]
    if missing:
        detail.append("\nModules missing from the committed map:")
        detail.extend(f"  {row}" for row in missing[:20])
    if stale:
        detail.append("\nRows in the committed map that no longer match the tree:")
        detail.extend(f"  {row}" for row in stale[:20])
    if not missing and not stale:
        detail.append("\nThe module rows agree; the surrounding prose or ordering differs.")

    pytest.fail("\n".join(detail))


def test_every_indexed_module_exists(repo_root: Path) -> None:
    """
    Every path named in the code map resolves to a real file.

    Guards the failure mode the generator cannot catch on its own: a hand-edit that adds a row
    for a module nobody ever wrote.

    TAGS: meta-tests, codemap, cross-links
    """
    target = repo_root / "docs" / "codemap.md"
    if not target.is_file():
        pytest.skip("docs/codemap.md does not exist yet")

    current_section: str | None = None
    broken: list[str] = []

    for line in target.read_text(encoding="utf-8").splitlines():
        if line.startswith("## `") and line.endswith("/`"):
            current_section = line[4:-2]
            continue
        if not line.startswith("| `") or current_section is None:
            continue

        name = line.split("`")[1]
        if not (repo_root / current_section / name).is_file():
            broken.append(f"{current_section}/{name}")

    assert not broken, "Code map references files that do not exist:\n  " + "\n  ".join(broken)
