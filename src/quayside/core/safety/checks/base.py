"""
The preflight check contract: what a check receives, and what it is allowed to do with it.

A check is a **pure function of its context**. It performs no I/O, opens no connection, and
mutates nothing — which is why the whole suite runs against the simulator, and why a plan can be
reviewed offline from a cached snapshot.

The rule that shapes everything here: **a check returns a verdict, it never raises.** Finding a
port conflict is a check succeeding, not failing. If a check cannot determine an answer it says
so — as a FAIL when the unknown is dangerous, a WARN when it is merely unfortunate — because an
exception escaping into the caller's `except` block turns "I could not tell" into "nothing was
wrong", and that is the failure mode this whole layer exists to prevent.

TAGS: safety, preflight, safety-check, severity, contract, side-effect-free
LINKS:
- src/quayside/core/models/checks.py — CheckResult, Severity, Evidence, PreflightReport
- src/quayside/core/safety/checks/registry.py — the ordered suite and the runner
- src/quayside/core/errors.py — the exceptions a check must NOT raise
- docs/safety-model.md — section 3, the table of eighteen checks
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from quayside.core.dns import HostResolution
from quayside.core.models import (
    CheckResult,
    DeploymentSpec,
    InventorySnapshot,
    NextProject,
    Severity,
    evidence_from,
)
from quayside.core.safety.ownership import OwnershipRegistry

__all__ = [
    "CheckContext",
    "PreflightCheck",
    "check_result",
    "fail",
    "passed",
    "warn",
]


@dataclass(frozen=True)
class CheckContext:
    """
    Everything the eighteen checks are allowed to look at.

    Deliberately a closed set. A check that wanted one more fact would have to add it here, which
    makes "what does preflight depend on?" answerable by reading one dataclass rather than
    eighteen modules — and makes it obvious when something is about to reach for live I/O.

    `project` and `artifact_size_bytes` are optional because some checks run before a build
    exists; the checks that need them say so by returning a verdict rather than assuming.
    `plan_change_token` is optional for the same reason and one step further along: on the first
    pass there is no plan yet, so there is no earlier picture of the server to compare against.

    TAGS: safety, preflight, value-object, side-effect-free, change-token
    """

    spec: DeploymentSpec
    snapshot: InventorySnapshot
    ownership: OwnershipRegistry
    project: NextProject | None = None
    artifact_size_bytes: int = 0
    build_root: Path | None = None
    confirmed_gates: frozenset[str] = field(default_factory=frozenset)
    transport_probe: Mapping[str, str] = field(default_factory=dict)
    # The `change_token` of the snapshot an already-built plan was computed against. Empty on the
    # first preflight pass, where no plan exists yet and there is nothing to compare against; a
    # caller re-running preflight before apply passes the token it recorded at plan time, and
    # `snapshot-freshness` turns a mismatch into a FAIL. The token travels rather than the earlier
    # snapshot so a plan reloaded from a journal can still be checked with no second snapshot in
    # memory.
    plan_change_token: str = ""
    # Windows reserves TCP ranges for Hyper-V, WSL and HTTP.sys. A port inside one refuses to
    # bind with an access error and nothing in any conflict table to point at, so the ranges have
    # to reach the port check explicitly - the snapshot does not carry them.
    excluded_port_ranges: tuple[tuple[int, int], ...] = ()
    # What each of the deployment's host names currently resolves to, keyed by the lowercased
    # name. DNS is the one fact about a deployment that is not on the server, and resolving it is
    # I/O, so it arrives here already looked up - exactly as transport_probe does. An empty
    # mapping means nobody has asked yet, which `dns-resolves` reports as unchecked rather than
    # as pointing elsewhere.
    dns_resolution: Mapping[str, HostResolution] = field(default_factory=dict)

    @property
    def snapshot_age_seconds(self) -> float | None:
        """
        How old the snapshot is, or None when it carries no timestamp.

        TAGS: safety, preflight, staleness, timestamp
        """
        collected = getattr(self.snapshot, "collected_at", None)
        if collected is None:
            return None
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc)
        reference = collected if collected.tzinfo else collected.replace(tzinfo=timezone.utc)
        return (now - reference).total_seconds()


class PreflightCheck(Protocol):
    """
    One check: a name, and a pure function from context to verdict.

    TAGS: safety, preflight, safety-check, protocol
    """

    name: str

    def __call__(self, context: CheckContext) -> CheckResult:
        """
        Evaluate this check. Must not raise, and must not perform I/O.

        TAGS: safety, preflight, safety-check
        """
        ...


def check_result(
    name: str,
    severity: Severity,
    message: str,
    *,
    evidence: Mapping[str, str] | None = None,
    remediation: str = "",
) -> CheckResult:
    """
    Build a `CheckResult` with evidence supplied as a plain mapping.

    Evidence is structured rather than folded into the message so the interface can show the
    observed values in a table and a test can assert on them without matching prose.

    TAGS: safety, preflight, safety-check, factory, evidence
    """
    return CheckResult(
        name=name,
        severity=severity,
        message=message,
        evidence=evidence_from(evidence or {}),
        remediation=remediation,
    )


def passed(name: str, message: str, **kwargs: object) -> CheckResult:
    """
    A PASS verdict.

    TAGS: safety, preflight, safety-check
    """
    return check_result(name, Severity.PASS, message, **kwargs)  # type: ignore[arg-type]


def warn(name: str, message: str, **kwargs: object) -> CheckResult:
    """
    A WARN verdict: proceed, but the operator must see this and acknowledge it.

    TAGS: safety, preflight, safety-check
    """
    return check_result(name, Severity.WARN, message, **kwargs)  # type: ignore[arg-type]


def fail(name: str, message: str, **kwargs: object) -> CheckResult:
    """
    A FAIL verdict: no plan is produced.

    There is no severity above this and no flag that downgrades it. A single FAIL ends the
    pipeline, which is only a credible guarantee while no override exists to add.

    TAGS: safety, preflight, safety-check, veto
    """
    return check_result(name, Severity.FAIL, message, **kwargs)  # type: ignore[arg-type]
