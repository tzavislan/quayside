"""
`dns-resolves`: does the name in the binding actually point at this server?

The one question preflight cannot answer by reading the server. Every other check inspects the
machine; this one inspects the world's opinion of where the machine is, which is why the lookup
happens in a controller and arrives here as data on `CheckContext.dns_resolution` — the same
arrangement `transport-health` uses for its probe. Nothing in this module performs I/O, and a
version of it that reached for a resolver would break the property that makes the whole suite
runnable against the simulator.

**This check warns and never fails, deliberately.** Deploying before cutting DNS over is a normal
order of operations, and arguably the right one: stage the site, verify it on the server, then
move the record so the cutover happens when the site is known to work. A FAIL would block that
sequence, and a check that blocks correct work is a check somebody switches off — which would put
the first crack in the guarantee that a FAIL anywhere in preflight has no override.

So the verdict states the consequence rather than forbidding anything: until the record is
changed, the site will not be reachable at that hostname, whatever else is true of the deployment.

TAGS: safety, preflight, safety-check, dns, resolution, host-header, severity
LINKS:
- src/quayside/core/dns/records.py — host_headers, and the records this compares reality against
- src/quayside/core/dns/resolver.py — produces the HostResolution values read here, and does the I/O
- src/quayside/core/safety/checks/base.py — CheckContext, including the dns_resolution field
- src/quayside/core/dns/README.md — why a DNS verdict is a warning, at length
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from quayside.core.dns import HostResolution, host_headers
from quayside.core.models import CheckResult
from quayside.core.safety.checks.base import CheckContext, passed, warn

__all__ = ["CHECK_NAME", "check_dns_resolves", "dns_verdict"]

CHECK_NAME = "dns-resolves"

# Said on every non-passing verdict. The operator is not being told off — deploying first is fine
# — they are being told the one thing that is still true afterwards.
UNREACHABLE_NOTE = (
    "The deployment itself is unaffected. Allow for propagation once the record is changed: a "
    "record corrected a minute ago can still resolve to the old address for minutes or hours, "
    "so one stale answer is not evidence that the deployment failed."
)


def _normalized(host: str) -> str:
    """
    The comparison form of a host name, matching how resolutions are keyed.

    TAGS: dns, host-header, normalization
    """
    return host.strip().rstrip(".").casefold()


def _describe(found: HostResolution) -> str:
    """
    One evidence line for a host whose DNS is not yet what the deployment needs.

    TAGS: dns, resolution, evidence, presentation
    """
    if found.lookup_failed:
        return f"{found.host} could not be looked up ({found.error})"
    if not found.resolves:
        return f"{found.host} does not resolve to any address"
    if not found.expected:
        # No expected address means nobody has established where this server is, so the lookup
        # succeeded and proved nothing. Saying "points elsewhere" here would accuse a record that
        # may be perfectly correct.
        return (
            f"{found.host} resolves to {', '.join(found.addresses)}, and this server's address "
            "is not known, so the two cannot be compared"
        )
    return (
        f"{found.host} resolves to {', '.join(found.addresses)}, "
        f"not {', '.join(found.expected)}"
    )


def dns_verdict(
    hosts: Sequence[str],
    resolutions: Mapping[str, HostResolution],
) -> CheckResult:
    """
    Judge a set of host names against what was resolved for them, warning at worst.

    Kept separate from `check_dns_resolves` so the DNS stage can reach the same judgement without
    assembling a `CheckContext` it has no snapshot for. One implementation, two callers, so the
    page and the preflight report can never disagree about what a hostname means.

    A host that was never looked up is reported as unchecked rather than as pointing elsewhere.
    "Nobody asked" and "the answer is wrong" are different facts, and collapsing them would teach
    an operator to ignore this row on every run where the lookup had not been made yet.

    TAGS: safety, preflight, safety-check, dns, severity, side-effect-free
    """
    wanted = [_normalized(host) for host in hosts if _normalized(host)]
    if not wanted:
        return passed(
            CHECK_NAME,
            "No binding carries a host header, so no name has to resolve to this server.",
        )

    if not resolutions:
        return warn(
            CHECK_NAME,
            f"DNS was not checked, so it is not known whether the site will be reachable at "
            f"its {len(wanted)} host name(s).",
            evidence={f"host{index}": host for index, host in enumerate(wanted, 1)},
            remediation=(
                "Open the DNS stage and press Check now. Until somebody looks, a deployment that "
                "succeeds in every other respect may still be unreachable. " + UNREACHABLE_NOTE
            ),
        )

    unchecked: list[str] = []
    problems: list[str] = []
    correct: list[str] = []
    for host in wanted:
        found = resolutions.get(host)
        if found is None:
            unchecked.append(host)
        elif found.points_here:
            correct.append(host)
        else:
            problems.append(_describe(found))

    if not problems and not unchecked:
        evidence = {found.host: found.summary for found in resolutions.values()}
        return passed(
            CHECK_NAME,
            f"All {len(correct)} host name(s) already resolve to this server.",
            evidence=evidence,
        )

    findings = [*problems, *(f"{host} was not looked up" for host in unchecked)]
    return warn(
        CHECK_NAME,
        f"{len(findings)} of {len(wanted)} host name(s) do not point at this server, so the site "
        "will be unreachable at them until the records are changed.",
        evidence={f"host{index}": text for index, text in enumerate(findings, 1)},
        remediation=(
            "Create or repoint the records listed on the DNS stage at your registrar. Deploying "
            "first and moving DNS afterwards is a normal sequence and nothing here blocks it. "
            + UNREACHABLE_NOTE
        ),
    )


def check_dns_resolves(context: CheckContext) -> CheckResult:
    """
    The preflight-shaped wrapper: read the spec's host headers and the resolutions handed in.

    TAGS: safety, preflight, safety-check, dns, side-effect-free
    """
    return dns_verdict(host_headers(context.spec), context.dns_resolution)
