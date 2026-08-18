"""
The collector must never emit a credential it read off a server.

Service wrappers keep their environment in plaintext, and that environment is where production
credentials live. The first elevated run of this collector against a real host printed a database
password, a JWT signing secret, an API key, and an OAuth client secret to the console and wrote
them into its own JSON file — a file whose intended destination was a committed test fixture. An
inventory tool that leaks the credentials of the server it surveys is worse than no tool.

These tests pin the two properties that fix depends on: every field that can carry a secret is
routed through a redaction helper, and the allowlist of names exempt from redaction stays small
and free of the patterns that carry secrets in practice.

TAGS: meta-tests, security, redaction, secrets, inventory, collector
LINKS:
- scripts/collect/10-helpers.ps1 — Protect-EnvironmentEntry and Protect-SensitiveText
- scripts/collect/50-node.ps1 — the service and process fields that must route through them
- docs/inventory-schema.md — the contract that documents these fields as redacted
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.meta

# Fields whose values originate on the surveyed server and can carry credentials.
GUARDED_ASSIGNMENTS = (
    ("appEnvironmentExtra", "Protect-EnvironmentEntry"),
    ("commandLine", "Protect-SensitiveText"),
    ("appParameters", "Protect-SensitiveText"),
)

# Names that must never be exempted from redaction, whatever they look like. DATABASE_URL is the
# reason: it carries a password in its query string, so any blanket *_URL exemption leaks it.
FORBIDDEN_IN_ALLOWLIST = ("_URL'", "DATABASE", "SECRET", "TOKEN", "KEY", "PASSWORD", "CREDENTIAL")


def _collect_dir(repo_root: Path) -> Path:
    """
    Resolve `scripts/collect/`, skipping when the collector has not been written yet.

    TAGS: meta-tests, discovery, skip-conditions
    """
    parts = repo_root / "scripts" / "collect"
    if not parts.is_dir():
        pytest.skip("scripts/collect/ does not exist yet")
    return parts


def test_secret_bearing_fields_are_redacted(repo_root: Path) -> None:
    """
    Every assignment of a secret-bearing field routes its value through a redaction helper.

    TAGS: meta-tests, security, redaction, secrets
    """
    parts = _collect_dir(repo_root)
    failures: list[str] = []

    # A field may be redacted inline, or assigned from a variable scrubbed just above it. The
    # window covers the latter without letting a helper call from an unrelated block count.
    lookback = 6

    for part in sorted(parts.glob("*.ps1")):
        lines = part.read_text(encoding="utf-8").splitlines()
        for index, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("#") or "=" not in stripped:
                continue
            for field, helper in GUARDED_ASSIGNMENTS:
                # Match the field only where it is being assigned, not merely mentioned.
                if not re.search(rf"\b{field}\s*=", stripped):
                    continue
                context = "\n".join(lines[max(0, index - lookback) : index + 1])
                if helper in context:
                    continue
                failures.append(
                    f"  {part.relative_to(repo_root).as_posix()}:{index + 1}: "
                    f"{field} assigned without {helper}\n      {stripped}"
                )

    assert not failures, (
        "These fields carry values read off a live server and reach stdout, a JSON file, and a "
        "committed fixture. Route each through its redaction helper:\n" + "\n".join(failures)
    )


def test_redaction_allowlist_stays_narrow(repo_root: Path) -> None:
    """
    The environment allowlist contains no name pattern that carries secrets in practice.

    TAGS: meta-tests, security, redaction, allowlist
    """
    helpers = _collect_dir(repo_root) / "10-helpers.ps1"
    if not helpers.is_file():
        pytest.skip("scripts/collect/10-helpers.ps1 does not exist yet")

    text = helpers.read_text(encoding="utf-8")
    match = re.search(r"\$safe\s*=\s*@\((?P<body>.*?)\)", text, re.DOTALL)
    assert match, "Protect-EnvironmentEntry no longer defines a $safe allowlist"

    body = match.group("body").upper()
    offenders = [token for token in FORBIDDEN_IN_ALLOWLIST if token in body]

    assert not offenders, (
        "The environment allowlist exempts a name pattern that carries credentials: "
        f"{', '.join(offenders)}. DATABASE_URL puts a password in its query string, which is why "
        "no blanket _URL exemption is safe. Add the specific variable the planner needs instead."
    )


def test_redaction_helpers_are_defined(repo_root: Path) -> None:
    """
    Both redaction helpers exist and are defined before the collectors that call them.

    Bundle order is filename order, and PowerShell resolves a function at call time — but the
    helpers living in a later part than their callers would still be a latent trap for anyone
    dot-sourcing the parts individually, as the test harness does.

    TAGS: meta-tests, security, redaction, bundle-order
    """
    parts = _collect_dir(repo_root)
    definitions: dict[str, str] = {}

    for part in sorted(parts.glob("*.ps1")):
        text = part.read_text(encoding="utf-8")
        for helper in ("Protect-EnvironmentEntry", "Protect-SensitiveText"):
            if re.search(rf"^function\s+{helper}\b", text, re.MULTILINE):
                definitions[helper] = part.name

    required = ("Protect-EnvironmentEntry", "Protect-SensitiveText")
    missing = [h for h in required if h not in definitions]
    assert not missing, f"Redaction helpers are not defined anywhere: {', '.join(missing)}"

    for helper, defining_part in definitions.items():
        for part in sorted(parts.glob("*.ps1")):
            if part.name >= defining_part:
                continue
            if re.search(rf"\b{helper}\b", part.read_text(encoding="utf-8")):
                pytest.fail(
                    f"{part.name} calls {helper}, which is not defined until {defining_part}. "
                    "Move the helper to an earlier-numbered part."
                )
