"""
Rule 1: no source file carries more than 600 executable lines.

Comments, docstrings and blank lines are free. The budget applies to the lines a reader has to
hold in their head, which is why the count comes from a tokenizer rather than `wc -l`.

TAGS: meta-tests, file-length, rule-1, maintainability
LINKS:
- CODING_RULES.md — rule 1, including why splitting must follow responsibility
- tests/meta/conventions.py — count_code_lines, the tokenizer-based counter used here
"""

from __future__ import annotations

from pathlib import Path

import pytest

from . import conventions

pytestmark = pytest.mark.meta


def _describe(offenders: list[tuple[str, int]]) -> str:
    """
    Turn the oversized files into a failure message that says what to do about them.

    TAGS: reporting, failure-messages
    """
    lines = [
        f"{len(offenders)} file(s) exceed the {conventions.MAX_CODE_LINES}-line budget "
        "(comments, docstrings and blank lines are not counted):",
        "",
    ]
    for name, count in offenders:
        over = count - conventions.MAX_CODE_LINES
        lines.append(f"  {name}: {count} executable lines ({over} over budget)")
    lines += [
        "",
        "Split each one by responsibility into a package directory — a module per concern,",
        "each with its own README.md and header block. Do not split at an arbitrary line",
        "number: two halves of one idea are harder to read than the whole idea was.",
    ]
    return "\n".join(lines)


def test_no_source_file_exceeds_the_line_budget(repo_root: Path) -> None:
    """
    Every hand-maintained `.py` and `.ps1` file stays within the executable-line budget.

    Files that declare themselves generated are exempt, because nobody reads or edits them —
    their sources are held to the budget instead, which is where the maintainability the rule
    protects actually lives. See `test_generated_files_have_smaller_sources`.

    TAGS: meta-tests, file-length, rule-1
    """
    files = list(conventions.iter_source_files(repo_root))
    if not files:
        pytest.skip("no .py or .ps1 files exist in the repository yet")

    offenders: list[tuple[str, int]] = []
    for path in files:
        if conventions.is_generated(path):
            continue
        count = conventions.count_code_lines(path)
        if count > conventions.MAX_CODE_LINES:
            offenders.append((path.relative_to(repo_root).as_posix(), count))

    assert not offenders, _describe(sorted(offenders, key=lambda item: -item[1]))


def test_generated_files_declare_a_generator(repo_root: Path) -> None:
    """
    A file claiming the generated exemption must say which tool produces it.

    Without this the marker is a blanket opt-out of rule 1: anyone could paste `GENERATED FILE`
    into a header to silence the budget. Naming the generator makes the claim checkable, and
    a separate bundle test proves the named tool really does reproduce the file.

    TAGS: meta-tests, file-length, rule-1, exemptions, generated-files
    """
    files = list(conventions.iter_source_files(repo_root))
    if not files:
        pytest.skip("no .py or .ps1 files exist in the repository yet")

    undeclared: list[str] = []
    for path in files:
        if not conventions.is_generated(path):
            continue
        head = conventions.read_source_text(path).splitlines()[: conventions.GENERATED_SCAN_LINES]
        if not any("tools/" in line for line in head):
            undeclared.append(path.relative_to(repo_root).as_posix())

    assert not undeclared, (
        "These files claim the generated exemption without naming the tool under tools/ that "
        "produces them:\n  " + "\n  ".join(sorted(undeclared))
    )
