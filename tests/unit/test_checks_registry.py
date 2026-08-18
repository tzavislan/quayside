"""
The suite itself: that all eighteen run, that they are named consistently, and that none can vanish.

Most of what this module asserts is about a failure mode the individual checks cannot cover, and
it is the one that would be invisible in production: a check that does not appear in the report at
all. If a bug in one check took the other seventeen off the report, or — worse — if a broken check
came back looking like a pass, the whole layer would still report "nothing wrong" while proving
nothing. So the assertions here are deliberately paranoid about absence: eighteen results, named
exactly, every one of them present after another has already failed.

Order is asserted too. It changes no individual verdict, but it decides which failure an operator
reads first, and the first FAIL is the one people act on.

TAGS: unit-tests, safety, preflight, safety-check, aggregation, reporting, error-handling, ordering
LINKS:
- src/quayside/core/safety/checks/registry.py — the module under test: ALL_CHECKS and run_preflight
- src/quayside/core/safety/checks/base.py — the contract every entry implements, "never raises" too
- src/quayside/core/models/checks.py — PreflightReport, which aggregates what the runner returns
- tests/fixtures/inventory/crowded_server.json — the real server the full-suite runs are driven from
- docs/safety-model.md — section 3, the canonical table of eighteen these names must agree with
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

import pytest

from quayside.core.inventory import parse_inventory
from quayside.core.models import CheckResult, DeploymentSpec, InventorySnapshot, Severity
from quayside.core.safety.checks.base import CheckContext, passed
from quayside.core.safety.checks.registry import ALL_CHECKS, CHECK_NAMES, run_preflight
from quayside.core.safety.ownership import OwnershipRegistry

SERVER = "vps-1"
EXPECTED_CHECK_COUNT = 18

# The five that must run before anything else. An unelevated session reports a server with no
# sites, and every collision check below would then agree the coast is clear.
ENVIRONMENT_FIRST = ("elevation", "ps-edition", "iis-present", "transport-health", "tar-present")

CheckFunction = Callable[[CheckContext], CheckResult]


@pytest.fixture(scope="module")
def snapshot(repo_root: Path) -> InventorySnapshot:
    """
    The real nine-site server, parsed once for the whole module.

    TAGS: unit-tests, fixtures, snapshot, inventory
    """
    document = json.loads(
        (repo_root / "tests" / "fixtures" / "inventory" / "crowded_server.json").read_text(
            encoding="utf-8"
        )
    )
    return parse_inventory(document, server_profile_id=SERVER)


@pytest.fixture()
def context(snapshot: InventorySnapshot) -> CheckContext:
    """
    A plain request against the real server, with no gates granted and nothing built yet.

    TAGS: unit-tests, fixtures, preflight
    """
    spec = DeploymentSpec(
        server_profile_id=SERVER,
        site_name="zavventures",
        app_pool_name="zavventures-pool",
        deploy_root=Path(r"C:\sites\zavventures"),
    )
    return CheckContext(spec=spec, snapshot=snapshot, ownership=OwnershipRegistry(SERVER))


def raising_check(name: str, error: Exception) -> CheckFunction:
    """
    A check that breaks its own contract, named as the real one it stands in for.

    The name is set explicitly because the runner derives the failure's name from `__name__` —
    that derivation is what has to be tested, not the stand-in's identity.

    TAGS: unit-tests, fixtures, safety-check, error-handling
    """

    def check(context: CheckContext) -> CheckResult:
        raise error

    check.__name__ = name
    return check


def check_always_agreeable(context: CheckContext) -> CheckResult:
    """
    A check that passes unconditionally, used to prove the runner kept going.

    TAGS: unit-tests, fixtures, safety-check
    """
    return passed("always-agreeable", "Nothing to object to.")


def names_of(results: tuple[CheckResult, ...]) -> tuple[str, ...]:
    """
    The check names from a run, in the order the report holds them.

    TAGS: unit-tests, preflight, reporting
    """
    return tuple(result.name for result in results)


def derived_name(check: CheckFunction) -> str:
    """
    The name the runner falls back to when a check raises instead of returning a verdict.

    TAGS: unit-tests, preflight, error-handling
    """
    return check.__name__.removeprefix("check_").replace("_", "-")


# --------------------------------------------------------------------------------------
# The roster
# --------------------------------------------------------------------------------------


def test_there_are_eighteen_checks_and_eighteen_names() -> None:
    """
    The number is quoted in the safety model, in the README, and in the interface. It is asserted
    here so that adding a check without documenting it fails the build rather than the reader.

    TAGS: unit-tests, preflight, safety-check
    """
    assert len(ALL_CHECKS) == EXPECTED_CHECK_COUNT
    assert len(CHECK_NAMES) == EXPECTED_CHECK_COUNT


def test_every_check_name_is_unique() -> None:
    """
    A duplicated name would let one result silently overwrite another in any lookup by name.

    TAGS: unit-tests, preflight, safety-check, invariant
    """
    assert len(set(CHECK_NAMES)) == len(CHECK_NAMES)


def test_no_check_appears_twice_in_the_suite() -> None:
    """
    TAGS: unit-tests, preflight, safety-check, invariant
    """
    assert len(set(ALL_CHECKS)) == len(ALL_CHECKS)


def test_the_function_names_agree_with_the_declared_names() -> None:
    """
    The runner derives a name from `__name__` only when a check raises, so the two spellings are
    never compared in production. If they disagreed, a broken check would be reported under a name
    that appears nowhere else — and a reader scanning for the eighteen would not notice it missing.

    TAGS: unit-tests, preflight, safety-check, error-handling, invariant
    """
    assert tuple(derived_name(check) for check in ALL_CHECKS) == CHECK_NAMES


def test_the_environment_checks_run_before_everything_else() -> None:
    """
    Order changes no verdict and decides which one is read first.

    TAGS: unit-tests, preflight, ordering, elevation, transport
    """
    assert CHECK_NAMES[: len(ENVIRONMENT_FIRST)] == ENVIRONMENT_FIRST


# --------------------------------------------------------------------------------------
# A full run
# --------------------------------------------------------------------------------------


def test_a_full_run_returns_every_check_in_order(context: CheckContext) -> None:
    """
    TAGS: unit-tests, preflight, aggregation, reporting
    """
    report = run_preflight(context)

    assert len(report.results) == EXPECTED_CHECK_COUNT
    assert names_of(report.results) == CHECK_NAMES


def test_the_real_server_exercises_all_three_severities(context: CheckContext) -> None:
    """
    A crowded box is exactly where a deployment tool should be hardest to satisfy. If this run ever
    came back uniformly green, the suite would be passing without engaging with anything.

    TAGS: unit-tests, preflight, severity, safety
    """
    report = run_preflight(context)
    severities = {result.severity for result in report.results}

    assert severities == {Severity.PASS, Severity.WARN, Severity.FAIL}
    assert report.blocks_planning
    assert report.worst_severity is Severity.FAIL


def test_every_check_runs_even_after_one_has_failed(context: CheckContext) -> None:
    """
    Stopping at the first FAIL would hand the operator one problem at a time across successive
    round trips to a production server, when the point of preflight is to learn everything wrong
    in a single pass.

    TAGS: unit-tests, preflight, aggregation, reporting
    """
    report = run_preflight(context)
    ordered = names_of(report.results)
    first_failure = min(ordered.index(result.name) for result in report.failures)

    assert first_failure < len(ordered) - 1
    assert ordered[first_failure + 1 :]
    assert set(ordered) == set(CHECK_NAMES)


def test_the_report_carries_its_provenance(context: CheckContext) -> None:
    """
    A report read later has to say which server it was about and when it was produced.

    TAGS: unit-tests, preflight, report, timestamp
    """
    report = run_preflight(context)

    assert report.server_profile_id == SERVER
    assert report.generated_at is not None
    assert report.generated_at.tzinfo is not None
    assert report.generated_at <= datetime.now(timezone.utc)


def test_an_explicit_selection_replaces_the_default_suite(context: CheckContext) -> None:
    """
    TAGS: unit-tests, preflight, aggregation, scope
    """
    report = run_preflight(context, checks=(check_always_agreeable,))

    assert names_of(report.results) == ("always-agreeable",)
    assert not report.blocks_planning


def test_an_empty_selection_produces_an_empty_report(context: CheckContext) -> None:
    """
    Nothing checked is not the same as nothing wrong, so the caller is left holding a report that
    plainly contains no verdicts rather than one that reads as clean.

    TAGS: unit-tests, preflight, aggregation, defensive
    """
    report = run_preflight(context, checks=())

    assert report.results == ()
    assert not report.blocks_planning


# --------------------------------------------------------------------------------------
# A check that breaks its own contract
# --------------------------------------------------------------------------------------


def test_a_raising_check_becomes_a_failure_naming_it(context: CheckContext) -> None:
    """
    "This check is broken" and "this check passed" must never look the same.

    The contract still forbids raising; this is the belt for that braces. An exception escaping
    into the caller's `except` block would turn "I could not tell" into "nothing was wrong", which
    is the exact failure mode the whole layer exists to prevent.

    TAGS: unit-tests, preflight, error-handling, defensive, safety, veto
    """
    broken = raising_check("check_port_conflict_union", RuntimeError("the registry grew a limb"))
    report = run_preflight(context, checks=(broken,))
    result = report.results[0]

    assert result.name == "port-conflict-union"
    assert result.severity is Severity.FAIL
    assert result.blocks
    assert "RuntimeError" in result.message
    assert "the registry grew a limb" in {row.detail for row in result.evidence}


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("boom"),
        AttributeError("'IisSite' object has no attribute 'app_pool'"),
        KeyError("collectedAt"),
        ValueError("port must be between 1 and 65535, got 0"),
        TypeError("unsupported operand"),
    ],
)
def test_no_kind_of_exception_can_produce_a_pass(
    context: CheckContext, error: Exception
) -> None:
    """
    Whatever went wrong inside a check, the one verdict it must never yield is a pass.

    TAGS: unit-tests, preflight, error-handling, safety, veto
    """
    report = run_preflight(context, checks=(raising_check("check_elevation", error),))

    assert report.results[0].severity is Severity.FAIL
    assert report.blocks_planning


def test_a_broken_check_does_not_take_the_others_off_the_report(
    context: CheckContext,
) -> None:
    """
    A bug in one check must not remove seventeen others from the report — including the ones that
    were going to say something the operator needed to read.

    TAGS: unit-tests, preflight, error-handling, aggregation, reporting
    """
    broken = raising_check("check_elevation", RuntimeError("no"))
    report = run_preflight(context, checks=(broken, check_always_agreeable, broken))

    assert names_of(report.results) == ("elevation", "always-agreeable", "elevation")
    assert [result.severity for result in report.results] == [
        Severity.FAIL,
        Severity.PASS,
        Severity.FAIL,
    ]


def test_a_broken_check_inside_the_real_suite_still_leaves_eighteen_results(
    context: CheckContext,
) -> None:
    """
    The same guarantee stated against the shipped roster rather than a hand-built selection.

    TAGS: unit-tests, preflight, error-handling, aggregation
    """
    sabotaged = list(ALL_CHECKS)
    sabotaged[0] = raising_check(ALL_CHECKS[0].__name__, RuntimeError("elevation exploded"))
    report = run_preflight(context, checks=sabotaged)

    assert names_of(report.results) == CHECK_NAMES
    assert report.result("elevation") is not None
    assert report.result("elevation").severity is Severity.FAIL  # type: ignore[union-attr]
    assert report.result("tar-present").severity is Severity.PASS  # type: ignore[union-attr]


def test_a_very_long_error_is_truncated_rather_than_dropped(context: CheckContext) -> None:
    """
    Evidence is rendered in a table cell. A traceback-sized string is trimmed, but the fact that
    the check broke is never lost to keep it short.

    TAGS: unit-tests, preflight, error-handling, evidence, presentation
    """
    broken = raising_check("check_tar_present", RuntimeError("x" * 5000))
    report = run_preflight(context, checks=(broken,))
    detail = next(row.detail for row in report.results[0].evidence if row.label == "error")

    assert len(detail) == 200
    assert report.results[0].severity is Severity.FAIL
