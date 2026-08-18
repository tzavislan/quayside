"""
Two surfaces carry raw server output off the engine. Both must go through the redactor.

The collector redacts at capture time because a real elevated run against a live host printed a
database password, a JWT signing secret, an API key and an OAuth client secret to the console.
That fix covers the inventory JSON. It covers neither of the other two paths a credential can take
out of this tool:

- **the log bus**, whose lines reach a text widget an operator screenshots;
- **the apply journal**, whose records reach a JSONL file that outlives the run.

Each has exactly one chokepoint — `LogBus.extend` and `Journal.append` — and this module asserts
that the chokepoint holds. The checks are structural rather than behavioural on purpose: a test
that merely fed one secret through would pass the day somebody adds a `raw=True` parameter beside
the redaction, and the point of a meta test is to fail on the *shape* of the bypass.

It also pins the two halves of the policy together. The Python redactor and the PowerShell
collector are one policy in two languages, and a vocabulary that drifts is worse than one that was
never shared: the log looks scrubbed by the same rules as the inventory and quietly is not.

TAGS: meta-tests, security, secrets, redaction, enforcement, static-analysis, ast
LINKS:
- src/quayside/core/util/redaction.py — the module both surfaces are required to route through
- src/quayside/controllers/logbus.py — the log-pane chokepoint asserted here
- src/quayside/core/executor/journal.py — the on-disk chokepoint asserted here
- scripts/collect/10-helpers.ps1 — $secretish and $safe, the lists this proves have not drifted
- tests/unit/test_redaction.py — the behaviour of the redactor itself, pattern by pattern
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from quayside.core.util import REDACTED, SAFE_ENVIRONMENT_NAMES, SECRET_NAME_STEMS

pytestmark = pytest.mark.meta

REDACTION_PACKAGE = "quayside.core.util"

# Any of these names appearing inside a function body means the text passing through it was handed
# to the redactor. Listed rather than matched loosely so a helper called `redacted_maybe` does not
# satisfy the check by accident.
REDACTION_ENTRY_POINTS = frozenset(
    {"feed", "feed_many", "redact", "redact_lines", "redact_structure"}
)


def _parse(path: Path) -> ast.Module:
    """
    Parse one source file, failing the test rather than erroring when it is missing.

    TAGS: meta-tests, ast, parsing
    """
    if not path.is_file():
        pytest.fail(f"{path} does not exist, so its redaction chokepoint cannot be checked")
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _find_function(tree: ast.Module, class_name: str, function_name: str) -> ast.FunctionDef:
    """
    Locate one method by class and name, failing with a useful message when it has moved.

    A rename is not a violation, but it does mean this test is no longer watching what it claims
    to watch, so it has to be loud rather than silently vacuous.

    TAGS: meta-tests, ast, discovery
    """
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef) or node.name != class_name:
            continue
        for child in ast.walk(node):
            if isinstance(child, ast.FunctionDef) and child.name == function_name:
                return child
    pytest.fail(
        f"{class_name}.{function_name} no longer exists. It was the single point every line or "
        "record passed through on its way out; whatever replaced it needs the same guarantee, and "
        "this test needs to be pointed at it."
    )


def _called_names(node: ast.AST) -> set[str]:
    """
    Every identifier called as a function or a method anywhere inside a subtree.

    TAGS: meta-tests, ast, static-analysis
    """
    names: set[str] = set()
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        target = child.func
        if isinstance(target, ast.Name):
            names.add(target.id)
        elif isinstance(target, ast.Attribute):
            names.add(target.attr)
    return names


def _imported_from(tree: ast.Module, module: str) -> set[str]:
    """
    The names a module imports from one package.

    TAGS: meta-tests, ast, imports
    """
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "") == module:
            found.update(alias.name for alias in node.names)
    return found


def _ps_string_literals(text: str) -> list[str]:
    """
    The single-quoted string literals in a fragment of PowerShell, in source order.

    Enough of a parser for the two list assignments this test reads. Both are plain literals with
    no interpolation, because a redaction vocabulary that depended on runtime state would be
    unreviewable.

    TAGS: meta-tests, powershell, parsing
    """
    return re.findall(r"'([^']*)'", text)


def _ps_assignment(text: str, variable: str) -> str:
    """
    The right-hand side of one PowerShell assignment, following `+` continuations across lines.

    TAGS: meta-tests, powershell, parsing
    """
    match = re.search(rf"\${variable}\s*=\s*(?P<body>.*?)(?=\r?\n\s*(?:\r?\n|\S+\s*=|if|return))",
                      text, re.DOTALL)
    if match is None:
        pytest.fail(f"${variable} is no longer assigned in scripts/collect/10-helpers.ps1")
    return match.group("body")


@pytest.fixture()
def helpers_source(repo_root: Path) -> str:
    """
    The text of the collector's helper script, skipping when it is not present.

    TAGS: meta-tests, fixtures, collector
    """
    path = repo_root / "scripts" / "collect" / "10-helpers.ps1"
    if not path.is_file():
        pytest.skip("scripts/collect/10-helpers.ps1 does not exist yet")
    return path.read_text(encoding="utf-8")


# --------------------------------------------------------------------------------------
# The log pane
# --------------------------------------------------------------------------------------


def test_the_log_bus_imports_the_redactor(repo_root: Path) -> None:
    """
    `logbus.py` takes its redaction from the shared module rather than rolling its own.

    TAGS: meta-tests, security, redaction, imports
    """
    tree = _parse(repo_root / "src" / "quayside" / "controllers" / "logbus.py")
    imported = _imported_from(tree, REDACTION_PACKAGE)

    assert imported, (
        f"logbus.py imports nothing from {REDACTION_PACKAGE}. Every line it buffers is raw stdout "
        "from somebody else's production server, and the pane it feeds gets screenshotted."
    )


def test_every_line_is_redacted_before_it_is_buffered(repo_root: Path) -> None:
    """
    `LogBus.extend` stores the result of a call, never the line it was handed.

    Redaction has to happen at ingest rather than at render. A secret that reaches the buffer is
    already available to every consumer downstream — a second view, a clipboard copy, an export
    written later by somebody who never read this test.

    TAGS: meta-tests, security, redaction, enforcement, ast
    """
    tree = _parse(repo_root / "src" / "quayside" / "controllers" / "logbus.py")
    extend = _find_function(tree, "LogBus", "extend")

    assert _called_names(extend) & REDACTION_ENTRY_POINTS, (
        "LogBus.extend calls nothing from the redactor. It is the one door into the buffer, so a "
        "credential that gets past it is rendered, screenshotted and copyable."
    )

    stored = [
        call.args[0]
        for call in ast.walk(extend)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr in {"append", "extend"}
        and call.args
        and isinstance(call.func.value, ast.Attribute)
        and call.func.value.attr == "_pending"
    ]
    assert stored, "LogBus.extend no longer appends to _pending; point this test at the new buffer"
    assert all(isinstance(value, ast.Call) for value in stored), (
        "LogBus.extend buffers a value that is not the result of a call, which means a raw line "
        "is reaching the buffer unredacted."
    )


def test_the_log_bus_has_exactly_one_way_into_the_buffer(repo_root: Path) -> None:
    """
    Nothing but `extend` touches `_pending.append`, so redacting there covers every producer.

    `append` delegating to `extend` is what makes one guarded door sufficient. A second writer
    would be a second door, and it would not be obvious from reading either one.

    TAGS: meta-tests, security, redaction, enforcement, ast
    """
    tree = _parse(repo_root / "src" / "quayside" / "controllers" / "logbus.py")

    appenders = {
        function.name
        for function in ast.walk(tree)
        if isinstance(function, ast.FunctionDef)
        for call in ast.walk(function)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "append"
        and isinstance(call.func.value, ast.Attribute)
        and call.func.value.attr == "_pending"
    }

    assert appenders == {"extend"}, (
        "these methods write to the log buffer directly: "
        + ", ".join(sorted(appenders - {"extend"}))
        + ". Route them through extend, which is where redaction happens."
    )

    public_append = _find_function(tree, "LogBus", "append")
    assert "extend" in _called_names(public_append), (
        "LogBus.append no longer delegates to extend, so it is a second unguarded ingest path."
    )


def test_clearing_the_log_bus_resets_the_redactor(repo_root: Path) -> None:
    """
    A run cut off inside a private key block does not leave the next run's first lines blanked.

    The redactor carries one piece of state across lines. Discarding the buffer without discarding
    that state is the kind of bug that looks like the log pane silently swallowing output.

    TAGS: meta-tests, redaction, defensive, ast
    """
    tree = _parse(repo_root / "src" / "quayside" / "controllers" / "logbus.py")
    clear = _find_function(tree, "LogBus", "clear")

    assert "reset" in _called_names(clear), (
        "LogBus.clear does not reset the redactor, so a half-seen private key block survives into "
        "the next run and blanks lines that are not part of it."
    )


# --------------------------------------------------------------------------------------
# The journal
# --------------------------------------------------------------------------------------


def test_the_journal_imports_the_redactor(repo_root: Path) -> None:
    """
    `journal.py` takes its redaction from the shared module rather than rolling its own.

    TAGS: meta-tests, security, redaction, imports, journal
    """
    tree = _parse(repo_root / "src" / "quayside" / "core" / "executor" / "journal.py")

    assert _imported_from(tree, REDACTION_PACKAGE), (
        f"journal.py imports nothing from {REDACTION_PACKAGE}. Its records carry a step's command "
        "previews and its error text, and the file outlives the run."
    )


def test_every_record_is_redacted_before_it_is_written(repo_root: Path) -> None:
    """
    `Journal.append` redacts the payload, and it is the only method that builds a record.

    The write-ahead discipline already forces every mutation through `append`; this makes that one
    path the redaction point too, so there is a single place a reviewer has to check.

    TAGS: meta-tests, security, redaction, enforcement, journal, ast
    """
    tree = _parse(repo_root / "src" / "quayside" / "core" / "executor" / "journal.py")
    append = _find_function(tree, "Journal", "append")

    assert _called_names(append) & REDACTION_ENTRY_POINTS, (
        "Journal.append does not redact its payload. Every typed helper funnels through it, so "
        "this is the one place that can guarantee no credential reaches the file."
    )

    builders = {
        function.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ClassDef) and node.name == "Journal"
        for function in ast.walk(node)
        if isinstance(function, ast.FunctionDef)
        for call in ast.walk(function)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Name)
        and call.func.id == "JournalRecord"
    }

    assert builders <= {"append"}, (
        "these Journal methods construct a record without going through append: "
        + ", ".join(sorted(builders - {"append"}))
        + ". Each one is an unredacted write path."
    )


def test_nothing_else_opens_the_journal_file_for_writing(repo_root: Path) -> None:
    """
    Only `Journal.append` opens the journal in append mode.

    A second writer would bypass both the redaction and the fsync, and the second omission is as
    serious as the first: a mutation this file cannot describe is a mutation nobody knows to undo.

    TAGS: meta-tests, security, redaction, journal, write-ahead, ast
    """
    tree = _parse(repo_root / "src" / "quayside" / "core" / "executor" / "journal.py")

    writers = {
        function.name
        for function in ast.walk(tree)
        if isinstance(function, ast.FunctionDef)
        for call in ast.walk(function)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "open"
        and any(
            isinstance(arg, ast.Constant) and isinstance(arg.value, str) and "a" in arg.value
            for arg in call.args
        )
    }

    assert writers <= {"append"}, (
        "these functions open the journal for appending outside Journal.append: "
        + ", ".join(sorted(writers - {"append"}))
    )


# --------------------------------------------------------------------------------------
# The two halves of one policy
# --------------------------------------------------------------------------------------


def test_the_credential_vocabulary_matches_the_collectors(helpers_source: str) -> None:
    """
    `SECRET_NAME_STEMS` is the collector's `$secretish`, alternative for alternative.

    Two vocabularies that drift are worse than one that was never shared: the log would look
    scrubbed by the same rules as the inventory and quietly would not be.

    TAGS: meta-tests, security, redaction, drift-detection
    """
    literals = _ps_string_literals(_ps_assignment(helpers_source, "secretish"))
    collector = [part for part in "".join(literals).split("|") if part]

    assert list(SECRET_NAME_STEMS) == collector, (
        "the Python and PowerShell credential vocabularies have drifted.\n"
        f"  python:     {list(SECRET_NAME_STEMS)}\n"
        f"  collector:  {collector}\n"
        "Change both, in the same commit, or the two surfaces stop agreeing about what a "
        "credential looks like."
    )


def test_the_environment_allowlist_matches_the_collectors(helpers_source: str) -> None:
    """
    `SAFE_ENVIRONMENT_NAMES` is the collector's `$safe`, name for name.

    TAGS: meta-tests, security, redaction, allowlist, drift-detection
    """
    collector = set(_ps_string_literals(_ps_assignment(helpers_source, "safe")))

    assert collector == set(SAFE_ENVIRONMENT_NAMES), (
        "the Python and PowerShell environment allowlists have drifted.\n"
        f"  only in python:    {sorted(SAFE_ENVIRONMENT_NAMES - collector)}\n"
        f"  only in collector: {sorted(collector - SAFE_ENVIRONMENT_NAMES)}"
    )


def test_the_allowlist_still_exempts_nothing_that_carries_a_secret() -> None:
    """
    No name on the allowlist is one of the shapes that carries credentials in practice.

    `DATABASE_URL` is the standing reason: the password rides in its query string, so any blanket
    `_URL` exemption leaks it. That is not hypothetical — it is one of the four values that
    reached a console during the run this whole defence exists because of.

    `ASPNETCORE_URLS` is the one deliberate near-miss and it is allowed. It is a list of bind
    addresses, it is what port-conflict detection reads, and it has no userinfo component; the
    check is written as a suffix so that name passes and a new `*_URL` does not.

    TAGS: meta-tests, security, redaction, allowlist
    """
    forbidden = ("DATABASE", "SECRET", "TOKEN", "KEY", "PASSWORD", "CREDENTIAL")
    offenders = sorted(
        name
        for name in SAFE_ENVIRONMENT_NAMES
        if name.upper().endswith("_URL") or any(part in name.upper() for part in forbidden)
    )

    assert not offenders, (
        "the environment allowlist exempts a name pattern that carries credentials: "
        + ", ".join(offenders)
    )


def test_the_marker_is_the_one_the_collector_writes(helpers_source: str) -> None:
    """
    Both halves write `[redacted]`, so an inventory file and a log pane read the same way.

    TAGS: meta-tests, redaction, presentation, drift-detection
    """
    assert REDACTED in helpers_source, (
        f"the collector no longer writes {REDACTED!r}. One convention or the reader has to learn "
        "two."
    )
