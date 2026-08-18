"""
Rule 2: every source file opens with a description, tags, and a LINKS list.

Two files are exempt. A `__init__.py` that contains nothing but imports and `__all__` is a
re-export shim with no behaviour to describe, and a `test_*.py` module documents itself through
its name and its assertions. Test *helpers* are not exempt: `conventions.py` and any
`conftest.py` carry machinery a reader must understand before trusting what it reports.

TAGS: meta-tests, header-blocks, documentation, rule-2
LINKS:
- CODING_RULES.md — rule 2, including the shape of a complete header block
- tests/meta/conventions.py — parse_header_block and validate_header_block do the work
- docs/tags.md — the tag vocabulary a new tag should be checked against first
"""

from __future__ import annotations

from pathlib import Path

import pytest

from . import conventions

pytestmark = pytest.mark.meta


def _collect_problems(paths: list[Path], repo_root: Path) -> list[str]:
    """
    Validate the header block of every path, returning one formatted report per bad file.

    TAGS: header-blocks, validation, reporting
    """
    reports: list[str] = []
    for path in paths:
        block = conventions.parse_header_block(path)
        problems = conventions.validate_header_block(block)
        if not problems:
            continue
        name = path.relative_to(repo_root).as_posix()
        reports.append(name + "\n" + "\n".join(f"      - {problem}" for problem in problems))
    return reports


def _fail_message(reports: list[str], example: str) -> str:
    """
    Assemble the failure text: what is wrong, then a template showing what right looks like.

    TAGS: reporting, failure-messages
    """
    return "\n".join(
        [
            f"{len(reports)} file(s) have an incomplete header block:",
            "",
            *(f"  {report}" for report in reports),
            "",
            "A complete header block looks like this:",
            "",
            example,
        ]
    )


PYTHON_EXAMPLE = '''    """
    One-line summary of what this module is for, in plain language.

    TAGS: transport, remoting, powershell
    LINKS:
    - src/quayside/core/transport/encoded.py — builds the -EncodedCommand payload
    """'''

POWERSHELL_EXAMPLE = """    <#
    One-line summary of what this script does, in plain language.

    TAGS: inventory, iis, read-only
    LINKS:
    - src/quayside/core/inventory.py — parses the JSON this script emits
    #>"""


def test_python_files_have_complete_header_blocks(repo_root: Path) -> None:
    """
    Every Python file that rule 2 applies to opens with a complete module docstring.

    TAGS: meta-tests, header-blocks, python, rule-2
    """
    paths = [
        path
        for path in conventions.iter_python_files(repo_root)
        if conventions.requires_header_block(path, repo_root)
    ]
    if not paths:
        pytest.skip("no Python files subject to rule 2 exist in the repository yet")

    reports = _collect_problems(paths, repo_root)
    assert not reports, _fail_message(reports, PYTHON_EXAMPLE)


def test_powershell_files_have_complete_header_blocks(repo_root: Path) -> None:
    """
    Every PowerShell file opens with a complete `<# #>` header block.

    TAGS: meta-tests, header-blocks, powershell, rule-2
    """
    paths = list(conventions.iter_powershell_files(repo_root))
    if not paths:
        pytest.skip("no .ps1 or .psm1 files exist in the repository yet")

    reports = _collect_problems(paths, repo_root)
    assert not reports, _fail_message(reports, POWERSHELL_EXAMPLE)


def test_the_shared_test_engine_documents_itself(repo_root: Path) -> None:
    """
    `tests/meta/conventions.py` carries a header block of its own.

    Called out separately from the sweep above because it is the one test helper the whole
    suite depends on, and an exemption quietly widening to cover it would go unnoticed.

    TAGS: meta-tests, header-blocks, self-check, rule-2
    """
    path = repo_root / "tests" / "meta" / "conventions.py"
    if not path.is_file():
        pytest.skip(f"{path} does not exist")

    assert conventions.requires_header_block(path, repo_root), (
        "conventions.py must never be exempt from rule 2 — it is a non-trivial test helper"
    )
    problems = conventions.validate_header_block(conventions.parse_header_block(path))
    assert not problems, "tests/meta/conventions.py header block: " + "; ".join(problems)
