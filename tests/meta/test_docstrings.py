"""
Rule 3: every public function, method and class carries a docstring with tags.

Scope is the code that ships plus the helpers that test it — `src/`, `scripts/`,
and any module under `tests/` that is not itself a `test_*.py`. Test functions
are excluded on purpose: `test_core_does_not_import_qt` needs no prose to explain itself, and
demanding a tagged docstring on every assertion would buy noise rather than clarity.

TAGS: meta-tests, docstrings, documentation, rule-3
LINKS:
- CODING_RULES.md — rule 3, including which definitions are exempt
- tests/meta/conventions.py — find_undocumented_functions applies the exemptions
"""

from __future__ import annotations

from pathlib import Path

import pytest

from . import conventions

pytestmark = pytest.mark.meta

# Trees whose modules are production or infrastructure code rather than test cases.
DOCUMENTED_TREES = ("src", "scripts")


def _in_scope(relative: Path) -> bool:
    """
    Report whether rule 3 is checked for a file at this repository-relative path.

    TAGS: scope, filtering, rule-3
    """
    parts = relative.parts
    if len(parts) == 1:
        return True
    if parts[0] in DOCUMENTED_TREES:
        return True
    if parts[0] == "tests":
        return not relative.name.startswith("test_")
    return False


def _describe(issues: list[conventions.DocIssue], repo_root: Path) -> str:
    """
    Render the undocumented definitions as a failure message grouped by file.

    TAGS: reporting, failure-messages
    """
    by_file: dict[str, list[conventions.DocIssue]] = {}
    for issue in issues:
        name = issue.path.relative_to(repo_root).as_posix()
        by_file.setdefault(name, []).append(issue)

    lines = [f"{len(issues)} definition(s) are missing required documentation:", ""]
    for name in sorted(by_file):
        lines.append(f"  {name}")
        for issue in by_file[name]:
            lines.append(f"      line {issue.lineno}: {issue.kind} {issue.name!r} {issue.problem}")
    lines += [
        "",
        "Each needs a docstring with a plain-language description and an TAGS line.",
        "Exempt: dunder methods, @overload stubs, one-line property accessors, one-line",
        "delegating wrappers, and private helpers of "
        f"{conventions.PRIVATE_HELPER_MAX_LINES} executable lines or fewer.",
    ]
    return "\n".join(lines)


def test_public_definitions_are_documented(repo_root: Path) -> None:
    """
    No public function, method or class in the shipped code lacks a tagged docstring.

    TAGS: meta-tests, docstrings, rule-3
    """
    paths = [
        path
        for path in conventions.iter_python_files(repo_root)
        if _in_scope(path.relative_to(repo_root))
    ]
    if not paths:
        pytest.skip("no Python modules subject to rule 3 exist in the repository yet")

    issues: list[conventions.DocIssue] = []
    for path in paths:
        issues.extend(conventions.find_undocumented_functions(path))

    assert not issues, _describe(issues, repo_root)
