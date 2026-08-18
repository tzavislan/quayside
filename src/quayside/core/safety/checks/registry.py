"""
The ordered suite of eighteen checks, and the runner that produces a report from them.

Order is not cosmetic. Environment runs first because every later check reads data that is only
meaningful once it passes — an unelevated session reports a server with no sites, and every
collision check would then agree the coast is clear. Running them in a different order would not
change any individual verdict, but it would change which verdict an operator reads first, and the
first FAIL is the one people act on.

The runner catches exceptions from checks. That is not permission for a check to raise — the
contract still forbids it — but a bug in one check must not silently remove seventeen others from
the report. A check that raises is converted into a FAIL naming the check, because "this check is
broken" and "this check passed" must never look the same.

`DNS_CHECKS` sits beside them rather than among them. It holds the one check whose subject is not
the server, and which by design can never FAIL; the comment above it says why that keeps it out of
the gating suite.

TAGS: safety, preflight, safety-check, registry, aggregation, reporting, dns
LINKS:
- src/quayside/core/safety/checks/base.py — the contract every entry here implements
- src/quayside/core/models/checks.py — PreflightReport, which aggregates the verdicts
- src/quayside/core/safety/checks/dns.py — dns-resolves, and the argument for it warning only
- docs/safety-model.md — section 3, the canonical table of eighteen
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime, timezone

from quayside.core.models import CheckResult, PreflightReport
from quayside.core.safety.checks.base import CheckContext, fail
from quayside.core.safety.checks.capability import (
    check_module_httpplatform,
    check_node_runtime,
)
from quayside.core.safety.checks.collision import (
    check_binding_uniqueness,
    check_cert_available,
    check_physical_path_overlap,
    check_port_conflict_union,
    check_site_name_collision,
    check_sni_only,
)
from quayside.core.safety.checks.currency import (
    check_arr_dormant_rules,
    check_disk_space,
    check_ownership_drift,
    check_snapshot_freshness,
    check_standalone_build,
)
from quayside.core.safety.checks.dns import check_dns_resolves
from quayside.core.safety.checks.environment import (
    check_elevation,
    check_iis_present,
    check_ps_edition,
    check_tar_present,
    check_transport_health,
)

__all__ = ["ALL_CHECKS", "CHECK_NAMES", "DNS_CHECKS", "DNS_CHECK_NAMES", "run_preflight"]

CheckFunction = Callable[[CheckContext], CheckResult]

ALL_CHECKS: tuple[CheckFunction, ...] = (
    # Environment and transport — can we work here, and can we trust what we are told?
    check_elevation,
    check_ps_edition,
    check_iis_present,
    check_transport_health,
    check_tar_present,
    # Platform capability — is the machinery we depend on present?
    check_module_httpplatform,
    check_node_runtime,
    # Collision — would we take something that already belongs to someone else?
    check_site_name_collision,
    check_binding_uniqueness,
    check_port_conflict_union,
    check_sni_only,
    check_cert_available,
    check_physical_path_overlap,
    # Capacity, coexistence, payload, currency — correct, and still wrong.
    check_disk_space,
    check_arr_dormant_rules,
    check_standalone_build,
    check_snapshot_freshness,
    check_ownership_drift,
)

CHECK_NAMES: tuple[str, ...] = (
    "elevation",
    "ps-edition",
    "iis-present",
    "transport-health",
    "tar-present",
    "module-httpplatform",
    "node-runtime",
    "site-name-collision",
    "binding-uniqueness",
    "port-conflict-union",
    "sni-only",
    "cert-available",
    "physical-path-overlap",
    "disk-space",
    "arr-dormant-rules",
    "standalone-build",
    "snapshot-freshness",
    "ownership-drift",
)

# `dns-resolves` implements the same contract as the eighteen above and is deliberately not one
# of them. Two reasons, and the first is the load-bearing one:
#
# It can never FAIL, so it gates nothing. The eighteen are the suite whose worst verdict decides
# whether a plan may be built at all; a member that is structurally incapable of blocking would
# dilute what membership means. Deploying before the record is moved is a correct sequence, so a
# blocking DNS verdict would refuse correct work — see checks/dns.py for the argument in full.
#
# It is also the only check about something other than the target machine, and the number
# eighteen is quoted in the safety model, the README, the interface and the suite. Promoting this
# to a nineteenth is a one-line change here plus one to CHECK_NAMES, and it means updating each
# of those places in the same breath.
#
# It runs from the DNS stage, which resolves the names and reaches the same verdict through
# `dns_verdict`. Passing it to `run_preflight(context, checks=DNS_CHECKS)` produces a report of
# its own for any caller that wants one.
DNS_CHECKS: tuple[CheckFunction, ...] = (check_dns_resolves,)

DNS_CHECK_NAMES: tuple[str, ...] = ("dns-resolves",)


def _safely(check: CheckFunction, context: CheckContext) -> CheckResult:
    """
    Run one check, converting an unexpected exception into a FAIL rather than losing the report.

    The contract says a check returns a verdict and never raises. This is the belt for that
    braces: a bug in one check must not take the other seventeen off the report, and it must not
    be mistakable for a pass.

    TAGS: safety, preflight, error-handling, defensive
    """
    name = getattr(check, "__name__", "unknown").removeprefix("check_").replace("_", "-")
    try:
        return check(context)
    except Exception as error:  # noqa: BLE001 - a broken check must fail loudly, not vanish
        return fail(
            name,
            f"The {name} check raised {type(error).__name__} instead of returning a verdict.",
            evidence={"error": str(error)[:200]},
            remediation=(
                "This is a defect in the check itself. Treat the underlying question as "
                "unanswered — not as answered safely."
            ),
        )


def run_preflight(
    context: CheckContext,
    *,
    checks: Sequence[CheckFunction] | None = None,
) -> PreflightReport:
    """
    Run the full suite and aggregate the verdicts into a report.

    Every check runs even after one fails. Stopping at the first FAIL would hand the operator one
    problem at a time across successive round trips to a production server, when the whole point
    of preflight is to learn everything wrong in a single pass.

    TAGS: safety, preflight, aggregation, reporting
    """
    selected = tuple(checks) if checks is not None else ALL_CHECKS
    results = tuple(_safely(check, context) for check in selected)
    return PreflightReport(
        results=results,
        server_profile_id=context.spec.server_profile_id,
        generated_at=datetime.now(timezone.utc),
    )
