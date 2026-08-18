"""
The result shape every preflight check produces, and the report that collects them.

A check never raises to signal a problem and never decides on its own what happens next. It
returns a CheckResult carrying a severity, a sentence a human can act on, the evidence behind
the verdict, and the remediation. The report aggregates those, and the planner reads one
question off it: does anything here block planning?

Keeping evidence structured rather than pre-rendered is what lets the UI show a one-line
summary with the detail folded away — and lets a test assert on a specific fact instead of
matching a paragraph of prose.

TAGS: preflight, safety-check, severity, evidence, report
LINKS:
- src/quayside/core/models/inventory.py — the snapshot checks read their facts from
- src/quayside/core/models/plan.py — planning only starts once the report does not block
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum


class Severity(IntEnum):
    """
    How bad a check result is, ordered so the worst compares greatest.

    Being an IntEnum is load-bearing: `max(...)` over a run's severities yields the overall
    verdict, and sorting a result list puts what matters at the top without a lookup table.

    TAGS: severity, preflight, ordering, enum
    """

    PASS = 0
    WARN = 1
    FAIL = 2

    @property
    def label(self) -> str:
        """
        The word shown on the result badge.

        TAGS: severity, presentation
        """
        return {Severity.PASS: "Pass", Severity.WARN: "Warning", Severity.FAIL: "Fail"}[self]

    @property
    def blocks(self) -> bool:
        """
        True when a result of this severity stops planning.

        TAGS: severity, preflight, safety
        """
        return self is Severity.FAIL

    @property
    def needs_acknowledgement(self) -> bool:
        """
        True when the operator must actively accept the result before continuing.

        TAGS: severity, approval
        """
        return self is Severity.WARN


@dataclass(frozen=True, slots=True)
class Evidence:
    """
    One labelled fact supporting a check's verdict.

    Rows rather than free text: the UI's expander renders them as a two-column table, and a
    test can assert that a specific label appeared without depending on wording.

    TAGS: evidence, preflight, presentation, value-object
    """

    label: str
    detail: str

    @property
    def as_line(self) -> str:
        """
        The row flattened for a plain-text diagnostic export.

        TAGS: evidence, presentation
        """
        return f"{self.label}: {self.detail}"


def evidence_from(mapping: Mapping[str, str]) -> tuple[Evidence, ...]:
    """
    Build evidence rows from a mapping, preserving the caller's key order.

    Checks usually collect their facts into a dict as they go; this converts that to the
    immutable form a result stores without forcing every check to build tuples by hand.

    TAGS: evidence, preflight, normalization
    """
    return tuple(Evidence(label=key, detail=value) for key, value in mapping.items())


@dataclass(frozen=True, slots=True)
class CheckResult:
    """
    The verdict of one preflight check.

    `remediation` is not optional in spirit: any result that is not a pass should tell the
    operator what to do about it, because a warning nobody can act on is noise that trains
    people to click past the ones that matter.

    TAGS: safety-check, severity, evidence, remediation, value-object
    """

    name: str
    severity: Severity
    message: str
    evidence: tuple[Evidence, ...] = ()
    remediation: str = ""

    @classmethod
    def passed(cls, name: str, message: str, evidence: tuple[Evidence, ...] = ()) -> CheckResult:
        """
        A result saying the check found nothing wrong.

        TAGS: safety-check, factory
        """
        return cls(name=name, severity=Severity.PASS, message=message, evidence=evidence)

    @classmethod
    def warned(
        cls,
        name: str,
        message: str,
        *,
        remediation: str = "",
        evidence: tuple[Evidence, ...] = (),
    ) -> CheckResult:
        """
        A result the operator may proceed past once they have acknowledged it.

        TAGS: safety-check, factory, approval
        """
        return cls(
            name=name,
            severity=Severity.WARN,
            message=message,
            evidence=evidence,
            remediation=remediation,
        )

    @classmethod
    def failed(
        cls,
        name: str,
        message: str,
        *,
        remediation: str = "",
        evidence: tuple[Evidence, ...] = (),
    ) -> CheckResult:
        """
        A result that stops planning until the underlying condition changes.

        TAGS: safety-check, factory, safety
        """
        return cls(
            name=name,
            severity=Severity.FAIL,
            message=message,
            evidence=evidence,
            remediation=remediation,
        )

    @property
    def blocks(self) -> bool:
        """
        True when this result prevents a plan from being built.

        TAGS: safety-check, severity, safety
        """
        return self.severity.blocks

    @property
    def needs_acknowledgement(self) -> bool:
        """
        True when the operator has to accept this result before continuing.

        TAGS: safety-check, severity, approval
        """
        return self.severity.needs_acknowledgement

    @property
    def has_evidence(self) -> bool:
        """
        True when there is detail to show behind the summary line.

        TAGS: evidence, presentation
        """
        return bool(self.evidence)

    @property
    def headline(self) -> str:
        """
        Severity and message on one line, as the collapsed row reads.

        TAGS: safety-check, presentation
        """
        return f"[{self.severity.label}] {self.name}: {self.message}"


@dataclass(frozen=True, slots=True)
class PreflightReport:
    """
    Every check result from one preflight run against one server.

    The report answers three questions and nothing else: may planning start, what must the
    operator acknowledge first, and how did the run break down overall. Deciding what to do
    about a result belongs to the planner, not here.

    TAGS: preflight, report, severity, aggregation, value-object
    """

    results: tuple[CheckResult, ...] = ()
    server_profile_id: str = ""
    generated_at: datetime | None = None

    @property
    def blocks_planning(self) -> bool:
        """
        True when any check failed, meaning no plan may be built from this snapshot.

        TAGS: preflight, safety, severity
        """
        return any(result.blocks for result in self.results)

    @property
    def failures(self) -> tuple[CheckResult, ...]:
        """
        The results that block planning.

        TAGS: preflight, severity, failure-messages
        """
        return tuple(result for result in self.results if result.severity is Severity.FAIL)

    @property
    def warnings(self) -> tuple[CheckResult, ...]:
        """
        The results the operator must acknowledge before the plan can be applied.

        TAGS: preflight, severity, approval
        """
        return tuple(result for result in self.results if result.severity is Severity.WARN)

    @property
    def passes(self) -> tuple[CheckResult, ...]:
        """
        The results that found nothing wrong.

        TAGS: preflight, severity
        """
        return tuple(result for result in self.results if result.severity is Severity.PASS)

    @property
    def worst_severity(self) -> Severity:
        """
        The most severe result in the run, or PASS when there are no results at all.

        TAGS: preflight, severity, ordering
        """
        if not self.results:
            return Severity.PASS
        return max(result.severity for result in self.results)

    @property
    def counts_by_severity(self) -> dict[Severity, int]:
        """
        How many results landed at each severity, including the zeroes.

        Every severity is present so the summary row keeps a stable shape instead of dropping
        a column whenever a run happens to be clean.

        TAGS: preflight, severity, summary
        """
        tally = {severity: 0 for severity in Severity}
        for result in self.results:
            tally[result.severity] += 1
        return tally

    @property
    def sorted_results(self) -> tuple[CheckResult, ...]:
        """
        Results ordered worst first, then by check name for a stable read.

        TAGS: preflight, severity, ordering, presentation
        """
        return tuple(sorted(self.results, key=lambda result: (-int(result.severity), result.name)))

    @property
    def summary_line(self) -> str:
        """
        A one-line tally for the status bar.

        TAGS: preflight, summary, presentation
        """
        counts = self.counts_by_severity
        return (
            f"{counts[Severity.PASS]} passed, "
            f"{counts[Severity.WARN]} warning(s), "
            f"{counts[Severity.FAIL]} failure(s)"
        )

    def result(self, name: str) -> CheckResult | None:
        """
        Find one result by check name.

        TAGS: preflight, lookup
        """
        for candidate in self.results:
            if candidate.name == name:
                return candidate
        return None

    def with_result(self, result: CheckResult) -> PreflightReport:
        """
        Return a copy of the report with one more result appended.

        Checks are run and collected incrementally so the UI can fill the list as it goes; the
        report stays immutable so a half-collected report can be handed around safely.

        TAGS: preflight, report, immutability
        """
        return PreflightReport(
            results=(*self.results, result),
            server_profile_id=self.server_profile_id,
            generated_at=self.generated_at,
        )
