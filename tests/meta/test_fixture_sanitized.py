"""
No committed fixture may contain a credential or a real customer identifier.

Fixtures come from real production servers, which is what makes them worth having and also what
makes them dangerous. This repository is public. A capture pasted into the wrong place would put
a customer's domains, hostnames and — before the collector redacted them — their database
password into git history, where deleting the file does not remove it.

Two layers already stand in front of that: the collector redacts at capture time, and
`tools/sanitize_inventory.py` refuses to process a capture whose redaction failed. This is the
last one, and the only one that runs on what is actually about to be committed.

TAGS: meta-tests, security, secrets, fixtures, sanitization, privacy
LINKS:
- tools/sanitize_inventory.py — the tool that produces a fixture fit to commit
- tests/fixtures/inventory/README.md — the sanitization rules
- tests/meta/test_inventory_redaction.py — the collector-side redaction this backstops
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.meta

# An assignment whose value is anything other than the redaction marker.
SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[-_]?key|access[-_]?key|client[-_]?secret|"
    r"credential|connection[-_]?string)\s*=\s*(?!\[redacted\])[^\s\"',;\]]+"
)

# Shapes that are credentials regardless of what they are called.
CREDENTIAL_SHAPES = (
    (re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^\s\"']*:[^\s\"'@]+@"),
     "a database URL carrying an inline password"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."),
     "a JWT"),
    (re.compile(r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----"),
     "a private key"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
     "an AWS access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
     "a GitHub token"),
)

# Identifiers the sanitizer is supposed to have replaced, read from the git-ignored local mapping
# rather than hardcoded. The marker list is a list of real customer names, so putting it in the
# source would leak exactly what this test exists to keep out of the repository.
MAPPING_FILE = "tools/sanitize-map.local.json"


def _unsanitized_markers(repo_root: Path) -> tuple[str, ...]:
    """
    Every real identifier the sanitizer replaces, or an empty tuple when the mapping is absent.

    A checkout without the local mapping (anyone but the maintainer) has no customer names to
    check for, so the test skips rather than failing.

    TAGS: meta-tests, sanitization, privacy, configuration
    """
    path = repo_root / MAPPING_FILE
    if not path.is_file():
        return ()
    document = json.loads(path.read_text(encoding="utf-8"))
    return tuple(
        str(key) for section in ("domains", "names") for key in (document.get(section) or {})
    )


def _fixture_files(repo_root: Path) -> list[Path]:
    """
    Every JSON fixture under `tests/fixtures/`.

    TAGS: meta-tests, discovery, fixtures
    """
    fixtures = repo_root / "tests" / "fixtures"
    if not fixtures.is_dir():
        return []
    return sorted(fixtures.rglob("*.json"))


def test_fixtures_contain_no_credentials(repo_root: Path) -> None:
    """
    No fixture carries a secret, whether by name or by shape.

    TAGS: meta-tests, security, secrets, fixtures
    """
    files = _fixture_files(repo_root)
    if not files:
        pytest.skip("no JSON fixtures exist yet")

    failures: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        name = path.relative_to(repo_root).as_posix()

        for match in SECRET_ASSIGNMENT.finditer(text):
            failures.append(f"  {name}: unredacted assignment -> {match.group(0)[:60]}")
        for pattern, description in CREDENTIAL_SHAPES:
            if pattern.search(text):
                failures.append(f"  {name}: contains {description}")

    assert not failures, (
        "Fixtures are committed to a public repository and cannot be un-committed. "
        "Re-capture with the current collector, then run tools/sanitize_inventory.py:\n"
        + "\n".join(failures)
    )


def test_fixtures_are_sanitized(repo_root: Path) -> None:
    """
    No fixture still carries a real customer domain, product name, or hostname.

    TAGS: meta-tests, privacy, sanitization, fixtures
    """
    files = _fixture_files(repo_root)
    if not files:
        pytest.skip("no JSON fixtures exist yet")

    markers = _unsanitized_markers(repo_root)
    if not markers:
        pytest.skip(f"{MAPPING_FILE} is not present, so there are no identifiers to check for")

    failures: list[str] = []
    for path in files:
        text = path.read_text(encoding="utf-8").lower()
        name = path.relative_to(repo_root).as_posix()
        for marker in markers:
            if marker.lower() in text:
                failures.append(f"  {name}: contains {marker!r}")

    assert not failures, (
        "These fixtures look like raw captures. Run them through "
        "tools/sanitize_inventory.py before committing:\n" + "\n".join(failures)
    )


def test_inventory_fixtures_match_the_schema(repo_root: Path) -> None:
    """
    Every inventory fixture parses and carries the envelope the parser is written against.

    A fixture that silently lost its shape during sanitization would make the parser tests pass
    against something no server ever produced.

    TAGS: meta-tests, fixtures, json-contract, inventory
    """
    directory = repo_root / "tests" / "fixtures" / "inventory"
    if not directory.is_dir():
        pytest.skip("tests/fixtures/inventory/ does not exist yet")

    files = sorted(directory.glob("*.json"))
    if not files:
        pytest.skip("no inventory fixtures exist yet")

    for path in files:
        name = path.relative_to(repo_root).as_posix()
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as error:
            pytest.fail(f"{name} is not valid JSON: {error}")

        for key in ("schemaVersion", "collectedAt", "collector", "errors"):
            assert key in document, f"{name} is missing the required envelope key {key!r}"

        collector = document["collector"]
        for key in ("elevated", "psEdition", "is64BitProcess"):
            assert key in collector, f"{name} collector block is missing {key!r}"

        # A fixture recording an unelevated run has no collection sections to test against, and
        # would let a parser test pass without ever exercising the parser.
        if collector["elevated"]:
            for key in ("iis", "ssl", "ports", "node", "system"):
                assert key in document, f"{name} claims elevation but has no {key!r} section"
