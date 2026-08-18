"""
Rule 7: `scripts/inventory.ps1` runs against live production servers and may only read.

This is the test that stands between a discovery pass and an outage. It scans the script for
mutating cmdlet verbs, for `appcmd add|set|delete`, and for `netsh http add|delete|update`.

Two details keep it accurate rather than merely loud.

Comments are stripped before scanning. The script is *expected* to describe the verbs it must
never call — its own header block should say so plainly — and a scanner that could not tell
prose from code would fail the build for documenting the safety rule correctly. String
literals are still scanned, so a mutation smuggled into a here-string and handed to
`Invoke-Expression` is caught.

A short allowlist covers cmdlets whose names carry a banned verb but which cannot touch server
state: they act on the PowerShell session in memory and nothing else. Without it the script
could not even set `Set-StrictMode -Version Latest`, and the cheapest way to make the build
green would be to delete a safety directive. Every entry is justified beside its name.

TAGS: meta-tests, inventory, powershell, read-only, safety, rule-7
LINKS:
- CODING_RULES.md — rule 7, the source of the banned verb list
- scripts/inventory.ps1 — the script under scrutiny
- tests/meta/conventions.py — strip_powershell_comments handles quoting and here-strings
- src/quayside/core/safety/banned.py — the runtime counterpart that lints outbound commands
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import pytest

from . import conventions

pytestmark = pytest.mark.meta

INVENTORY_SCRIPT = Path("scripts") / "inventory.ps1"

# The verbs named by rule 7. Anchored at a word boundary and required to be followed by a
# hyphen and a word character, so `Get-WindowsOptionalFeature` and a variable named $newPath
# are untouched while `Restart-Service` is not.
MUTATING_VERB_RE = re.compile(
    r"\b(?:Set|New|Remove|Start|Stop|Restart|Add|Install|Enable|Disable)-\w+",
    re.IGNORECASE,
)

# Cmdlets that carry a banned verb but only ever alter the in-memory session: strictness mode,
# the current working directory, a session variable or alias, a .NET type loaded for the
# duration of the process, an object constructed in memory, or a property attached to one.
# None of them can reach IIS, the filesystem, the registry or a service.
SESSION_ONLY_CMDLETS = frozenset(
    {
        "set-strictmode",
        "set-psdebug",
        "set-variable",
        "set-location",
        "set-alias",
        "new-object",
        "new-variable",
        "new-timespan",
        "new-guid",
        "add-type",
        "add-member",
        "remove-variable",
    }
)

APPCMD_MUTATION_RE = re.compile(
    r"\bappcmd(?:\.exe)?[\"']?\s+(?P<verb>add|set|delete)\b",
    re.IGNORECASE,
)

NETSH_MUTATION_RE = re.compile(
    r"\bnetsh(?:\.exe)?\s+http\s+(?P<verb>add|delete|update)\b",
    re.IGNORECASE,
)

# Rule 6 forbids these outright anywhere in the project. A read-only script has even less
# business with them, and neither form is a hyphenated verb the scan above would notice.
SERVICE_DISRUPTION_RE = re.compile(r"\biisreset\b", re.IGNORECASE)
COMMIT_CHANGES_RE = re.compile(r"\.\s*CommitChanges\s*\(", re.IGNORECASE)
APPCMD_CONTROL_RE = re.compile(
    r"\bappcmd(?:\.exe)?[\"']?\s+(?P<verb>recycle|start|stop)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Finding:
    """
    One line of the inventory script that appears to change something.

    TAGS: inventory, safety, reporting
    """

    lineno: int
    text: str
    reason: str


def _script_path(repo_root: Path) -> Path:
    """
    Resolve the inventory script, skipping the test when the scripts tree is not written yet.

    TAGS: inventory, discovery, skip-conditions
    """
    scripts = repo_root / "scripts"
    if not scripts.is_dir():
        pytest.skip("scripts/ does not exist yet")
    path = repo_root / INVENTORY_SCRIPT
    if not path.is_file():
        pytest.skip(f"{INVENTORY_SCRIPT.as_posix()} has not been written yet")
    return path


def _scan_for_mutations(lines: list[conventions.ScriptLine]) -> list[Finding]:
    """
    Find every mutating call in the comment-free view of the script.

    TAGS: inventory, safety, read-only, rule-7
    """
    findings: list[Finding] = []
    for line in lines:
        code = line.code
        for match in MUTATING_VERB_RE.finditer(code):
            cmdlet = match.group(0)
            if cmdlet.lower() in SESSION_ONLY_CMDLETS:
                continue
            findings.append(Finding(line.number, line.raw.strip(), f"calls {cmdlet}"))
        appcmd = APPCMD_MUTATION_RE.search(code)
        if appcmd is not None:
            verb = appcmd.group("verb").lower()
            findings.append(Finding(line.number, line.raw.strip(), f"runs appcmd {verb}"))
        netsh = NETSH_MUTATION_RE.search(code)
        if netsh is not None:
            verb = netsh.group("verb").lower()
            findings.append(Finding(line.number, line.raw.strip(), f"runs netsh http {verb}"))
    return findings


def _scan_for_disruption(lines: list[conventions.ScriptLine]) -> list[Finding]:
    """
    Find calls that restart IIS or commit configuration through the managed API.

    TAGS: inventory, safety, iis, rule-6
    """
    findings: list[Finding] = []
    for line in lines:
        code = line.code
        if SERVICE_DISRUPTION_RE.search(code):
            findings.append(Finding(line.number, line.raw.strip(), "invokes iisreset"))
        if COMMIT_CHANGES_RE.search(code):
            findings.append(
                Finding(line.number, line.raw.strip(), "calls CommitChanges() on ServerManager")
            )
        control = APPCMD_CONTROL_RE.search(code)
        if control is not None:
            verb = control.group("verb").lower()
            findings.append(Finding(line.number, line.raw.strip(), f"runs appcmd {verb}"))
    return findings


def _describe(findings: list[Finding], headline: str) -> str:
    """
    Render findings with the line number and the original text of each offending line.

    TAGS: reporting, failure-messages, inventory
    """
    lines = [headline, ""]
    for finding in findings:
        lines.append(f"  {INVENTORY_SCRIPT.as_posix()}:{finding.lineno}: {finding.reason}")
        lines.append(f"      {finding.text}")
    lines += [
        "",
        "inventory.ps1 runs against live production servers. Every call in it must read and",
        "nothing else. If a value genuinely cannot be discovered without changing the server,",
        "it does not belong in the inventory pass — surface it as an unknown instead.",
    ]
    return "\n".join(lines)


def test_inventory_script_calls_no_mutating_cmdlets(repo_root: Path) -> None:
    """
    The inventory script contains no mutating cmdlet, no `appcmd add|set|delete`, and no
    `netsh http add|delete|update`.

    TAGS: meta-tests, inventory, read-only, safety, rule-7
    """
    path = _script_path(repo_root)
    lines = conventions.strip_powershell_comments(conventions.read_source_text(path))
    findings = _scan_for_mutations(lines)
    assert not findings, _describe(
        findings, f"{len(findings)} mutating call(s) found in a read-only script:"
    )


def test_inventory_script_never_restarts_or_commits(repo_root: Path) -> None:
    """
    The inventory script never restarts IIS and never commits a configuration change.

    Neither form is a hyphenated cmdlet verb, so the sweep above cannot see them; both would
    take a customer's sites down or write `applicationHost.config` behind the tool's back.

    TAGS: meta-tests, inventory, iis, safety, rule-6
    """
    path = _script_path(repo_root)
    lines = conventions.strip_powershell_comments(conventions.read_source_text(path))
    findings = _scan_for_disruption(lines)
    assert not findings, _describe(
        findings, f"{len(findings)} service-disrupting call(s) found in a read-only script:"
    )


def test_collector_parts_are_also_read_only(repo_root: Path) -> None:
    """
    Every source part under `scripts/collect/` is read-only on its own.

    The two tests above scan the generated bundle, and a separate test proves the bundle matches
    its parts — so in a consistent tree this is redundant. It is here for the inconsistent tree:
    a mutating call added to a part but not yet bundled would otherwise sit in the repository,
    passing review, until the next rebuild shipped it to a production server.

    TAGS: meta-tests, inventory, read-only, safety, rule-7, defense-in-depth
    """
    parts_dir = repo_root / "scripts" / "collect"
    if not parts_dir.is_dir():
        pytest.skip("scripts/collect/ does not exist yet")

    parts = sorted(parts_dir.glob("*.ps1"))
    if not parts:
        pytest.skip("scripts/collect/ contains no .ps1 parts yet")

    failures: list[str] = []
    for part in parts:
        lines = conventions.strip_powershell_comments(conventions.read_source_text(part))
        name = part.relative_to(repo_root).as_posix()
        for finding in _scan_for_mutations(lines) + _scan_for_disruption(lines):
            failures.append(f"  {name}:{finding.lineno}: {finding.reason}")

    assert not failures, (
        f"{len(failures)} mutating or disruptive call(s) found in the collector sources. "
        "These run against live production servers and may only read:\n" + "\n".join(failures)
    )
