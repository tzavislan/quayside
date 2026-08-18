"""
`scripts/inventory.ps1` is generated from `scripts/collect/*.ps1` and must match its parts.

The generated script is what actually runs on a customer's production server, so a drifted
bundle is not a documentation problem — it means the file under review is not the file that
executes. This test regenerates it and fails on any difference.

It also holds the generated exemption from rule 1 honest: the bundle is allowed to exceed the
600-line budget only because its sources do not, so each part is checked individually.

TAGS: meta-tests, inventory, powershell, packaging, drift-detection, rule-1
LINKS:
- tools/bundle_inventory.py — the generator this drives
- scripts/collect/ — the source parts
- scripts/inventory.ps1 — the generated artifact under test
- tests/meta/test_inventory_readonly.py — the read-only guarantee, checked on the parts too
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

from . import conventions

pytestmark = pytest.mark.meta

REGENERATE_HINT = "Run: python tools/bundle_inventory.py --write"


def _line_at(lines: list[str], index: int) -> str:
    """
    Return one line for a diff message, or a marker when the index is past the end.

    TAGS: meta-tests, failure-messages
    """
    return lines[index] if index < len(lines) else "<eof>"


def _load_bundler(repo_root: Path) -> ModuleType:
    """
    Import `tools/bundle_inventory.py` by path.

    TAGS: meta-tests, imports, importlib
    """
    module_path = repo_root / "tools" / "bundle_inventory.py"
    if not module_path.is_file():
        pytest.skip(f"{module_path} does not exist yet")

    module_name = "_test_inventory_bundler"
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        pytest.fail(f"could not build an import spec for {module_path}")

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def test_bundle_matches_its_parts(repo_root: Path) -> None:
    """
    The committed `scripts/inventory.ps1` is exactly what the bundler produces today.

    TAGS: meta-tests, inventory, drift-detection
    """
    bundler = _load_bundler(repo_root)
    target = repo_root / "scripts" / "inventory.ps1"

    if not target.is_file():
        pytest.fail(f"scripts/inventory.ps1 is missing. {REGENERATE_HINT}")

    expected = bundler.render(repo_root)
    actual = target.read_text(encoding="utf-8")

    if actual == expected:
        return

    expected_lines = expected.splitlines()
    actual_lines = actual.splitlines()
    first_diff = next(
        (
            index
            for index, (left, right) in enumerate(zip(expected_lines, actual_lines, strict=False))
            if left != right
        ),
        min(len(expected_lines), len(actual_lines)),
    )

    pytest.fail(
        f"scripts/inventory.ps1 is stale — it no longer matches scripts/collect/. "
        f"{REGENERATE_HINT}\n"
        f"  first difference at line {first_diff + 1}\n"
        f"  generated: {_line_at(expected_lines, first_diff)}\n"
        f"  committed: {_line_at(actual_lines, first_diff)}"
    )


def test_every_part_fits_the_line_budget(repo_root: Path) -> None:
    """
    Each collector part stays under the budget the assembled bundle is exempt from.

    This is the whole justification for the exemption. If the parts were allowed to grow without
    limit, splitting the script would have bought nothing.

    TAGS: meta-tests, file-length, rule-1, inventory
    """
    parts_dir = repo_root / "scripts" / "collect"
    if not parts_dir.is_dir():
        pytest.skip("scripts/collect/ does not exist yet")

    offenders: list[str] = []
    for part in sorted(parts_dir.glob("*.ps1")):
        count = conventions.count_code_lines(part)
        if count > conventions.MAX_CODE_LINES:
            over = count - conventions.MAX_CODE_LINES
            offenders.append(
                f"{part.relative_to(repo_root).as_posix()}: {count} lines ({over} over)"
            )

    assert not offenders, "Collector parts over the line budget:\n  " + "\n  ".join(offenders)


def test_bundle_is_not_edited_directly(repo_root: Path) -> None:
    """
    The generated script carries its warning banner and names the tool that rebuilds it.

    TAGS: meta-tests, inventory, generated-files, documentation
    """
    target = repo_root / "scripts" / "inventory.ps1"
    if not target.is_file():
        pytest.skip("scripts/inventory.ps1 does not exist yet")

    assert conventions.is_generated(target), (
        "scripts/inventory.ps1 no longer declares itself generated, so it would be held to the "
        f"600-line budget it cannot meet. {REGENERATE_HINT}"
    )

    head = "\n".join(
        target.read_text(encoding="utf-8").splitlines()[: conventions.GENERATED_SCAN_LINES]
    )
    assert "tools/bundle_inventory.py" in head, (
        "The generated banner must name tools/bundle_inventory.py so the next reader knows "
        "where to make the edit."
    )
