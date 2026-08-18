"""
Capacity, coexistence, payload and currency: the five checks that do not fit the other groups.

What they share is that each catches a way for a deployment to be *correct and still wrong*. The
plan collides with nothing, the machine is capable, the transport is honest — and the disk fills
halfway through, or the build being deployed is stale, or the server changed while the operator
was reading the plan.

`snapshot-freshness` is the one worth understanding. A plan is computed from a snapshot and
approved by a human, and both take time. If the server changed in between, the plan describes a
world that no longer exists — and its rollback records, which assume a known prior state, would
restore the wrong thing. So the plan is discarded rather than applied. Age and change are asked
separately, because they are separate questions: the token comparison catches a server that
changed four seconds ago, and the age threshold catches one nobody has looked at in an hour.

TAGS: safety, preflight, disk-space, arr, standalone, staleness, change-token, drift-detection
LINKS:
- src/quayside/core/safety/checks/base.py — the contract these implement
- src/quayside/core/models/inventory.py — InventorySnapshot.change_token, what freshness compares
- src/quayside/core/safety/ownership.py — detect_drift, which ownership-drift reports on
- src/quayside/core/models/project.py — NextProject, what standalone-build inspects
- docs/safety-model.md — section 3, "Capacity, coexistence, payload, and currency"
"""

from __future__ import annotations

from quayside.core.models import CheckResult, HostingPattern
from quayside.core.safety.checks.base import CheckContext, fail, passed, warn

__all__ = [
    "FRESHNESS_WARN_SECONDS",
    "HEADROOM_BYTES",
    "check_arr_dormant_rules",
    "check_disk_space",
    "check_ownership_drift",
    "check_snapshot_freshness",
    "check_standalone_build",
]

GIB = 1024**3
# Payload x2 covers the archive plus its extracted tree; the headroom is for logs, the retained
# previous release, and the fact that a Windows volume at zero free bytes fails in creative ways.
HEADROOM_BYTES = 1 * GIB
COMFORTABLE_MULTIPLE = 4
LOW_FREE_FRACTION = 0.10
FRESHNESS_WARN_SECONDS = 15 * 60


def _human(size: int) -> str:
    """
    Render a byte count for an operator rather than a machine.

    TAGS: presentation, formatting
    """
    if size >= GIB:
        return f"{size / GIB:.1f} GiB"
    return f"{size / (1024 * 1024):.0f} MiB"


def check_disk_space(context: CheckContext) -> CheckResult:
    """
    The target volume must hold the archive, the extracted tree, and the retained release.

    Running out mid-extract leaves a half-unpacked release and a site that may already have been
    repointed at it, which is a far more expensive failure than refusing up front.

    TAGS: safety, preflight, disk-space, capacity, deployment
    """
    payload = int(context.artifact_size_bytes or 0)
    target = str(context.spec.deploy_root or "")
    drive = (target[:1] or "c").upper()

    disk = next(
        (
            candidate
            for candidate in (context.snapshot.disks or ())
            if (candidate.drive or "").rstrip(":").upper() == drive
        ),
        None,
    )
    if disk is None:
        return warn(
            "disk-space",
            f"No disk information was collected for drive {drive}:.",
            remediation="Re-run the inventory, or confirm the deploy root is on a fixed disk.",
        )

    free = int(disk.free_bytes or 0)
    total = int(disk.total_bytes or 0)

    if not payload:
        return warn(
            "disk-space",
            f"Drive {drive}: has {_human(free)} free; the payload size is not yet known.",
            evidence={"free": _human(free)},
            remediation="Build the project so the payload can be measured before applying.",
        )

    required = payload * 2 + HEADROOM_BYTES
    if free < required:
        return fail(
            "disk-space",
            f"Drive {drive}: has {_human(free)} free; this deployment needs {_human(required)}.",
            evidence={
                "free": _human(free),
                "payload": _human(payload),
                "required": _human(required),
            },
            remediation=(
                "Running out during extraction leaves a half-unpacked release, possibly after "
                "the site has been repointed at it. Free space before deploying."
            ),
        )

    fraction = (free / total) if total else 1.0
    if free < payload * COMFORTABLE_MULTIPLE or fraction < LOW_FREE_FRACTION:
        return warn(
            "disk-space",
            f"Drive {drive}: has {_human(free)} free ({fraction:.0%} of the volume).",
            evidence={"free": _human(free), "payload": _human(payload)},
            remediation=(
                "Enough for this deploy, but retained releases accumulate. Reduce the retention "
                "count or free space soon."
            ),
        )

    return passed(
        "disk-space",
        f"Drive {drive}: has {_human(free)} free for a {_human(payload)} payload.",
    )


def check_arr_dormant_rules(context: CheckContext) -> CheckResult:
    """
    Report rewrite rules that a server-wide ARR proxy toggle would wake up.

    ARR being absent is a PASS. ARR being present and dormant is a WARN that enumerates each
    absolute-URL rule and the site that owns it, because nobody remembers what is in a web.config
    they last edited years ago, and those rules start proxying the instant the switch is flipped.

    **There is no FAIL, and this is a reconciliation rather than an omission.** The safety model
    used to describe one — a plan that enables the proxy without the `ARR_PROXY_ENABLE` gate — and
    a preflight check cannot produce it. Preflight is a pure function of a spec and a snapshot and
    runs *before* the planner; there is no plan in scope here to inspect, so a verdict about one
    could only ever be written and never reached. A spec listing a verdict the code cannot produce
    is worse than a smaller spec, because it reads as coverage.

    The tripwire it was meant to be already exists, one layer down and closer to the thing it
    guards. `core/planner/builder.py` raises `PlanError` for any step requesting
    `GateId.ARR_PROXY_ENABLE`, so a regression that emitted such a step would fail to produce a
    plan at all rather than producing one that had to be caught later — which is strictly earlier
    and stricter than a FAIL here would have been.

    TAGS: safety, preflight, arr, rewrite, proxy, gate, server-global
    LINKS:
    - src/quayside/core/planner/builder.py — raises PlanError on an ARR_PROXY_ENABLE step request
    """
    arr = context.snapshot.arr
    if arr is None or not getattr(arr, "installed", False):
        return passed("arr-dormant-rules", "ARR is not installed on this server.")

    proxy_enabled = bool(getattr(arr, "proxy_enabled", False))

    # The classifier already decided which sites are reverse proxies, from the same web.config
    # evidence this check would otherwise re-derive. Reading `detected_pattern` keeps one
    # definition of "this is an ARR site" rather than two that can drift apart.
    dormant = [
        f"{site.name} rewrites to an absolute URL"
        for site in context.snapshot.sites
        if site.web_config is not None
        and site.web_config.detected_pattern is HostingPattern.ARR_PROXY
    ]

    if not proxy_enabled and dormant:
        return warn(
            "arr-dormant-rules",
            f"ARR is installed but disabled, and {len(dormant)} rewrite rule(s) would activate "
            "if the proxy were ever enabled.",
            evidence={f"rule{index}": text for index, text in enumerate(dormant, 1)},
            remediation=(
                "This deployment does not enable the proxy. The list is here so the rules are "
                "visible to whoever eventually considers it."
            ),
        )

    if proxy_enabled:
        return passed(
            "arr-dormant-rules",
            f"ARR proxy is already enabled; {len(dormant)} site(s) rely on it. This deployment "
            "changes no ARR setting.",
            evidence={"proxyEnabled": "true", "proxiedSites": str(len(dormant))},
        )

    return passed("arr-dormant-rules", "ARR is installed and disabled, with no dormant rules.")


def check_standalone_build(context: CheckContext) -> CheckResult:
    """
    The local build must be Next.js standalone output.

    A default `next build` never emits `server.js`. Deploying one produces a site that starts,
    finds no entry point, and serves nothing — with no error until the first request. This check
    is the difference between catching that locally in a second and catching it on a customer's
    server after a maintenance window.

    TAGS: safety, preflight, nextjs, standalone, build, deployment
    """
    project = context.project
    if project is None:
        return fail(
            "standalone-build",
            "No local project was supplied, so the build output cannot be verified.",
            remediation="Select the Next.js project directory before planning.",
        )

    if not project.has_standalone_output:
        return fail(
            "standalone-build",
            "The project is not configured for standalone output.",
            evidence={
                "project": project.name or str(project.root),
                "nextConfig": str(project.next_config_path or "(not found)"),
            },
            remediation=(
                'Set output: "standalone" in next.config and rebuild. A default build emits no '
                "server.js, so the deployed site would have no entry point to start."
            ),
        )

    build_root = context.build_root
    if build_root is None:
        return warn(
            "standalone-build",
            "The project targets standalone output, but no build directory was supplied to check.",
            remediation="Run the build so its output can be verified before deploying.",
        )

    required = {
        "server.js": build_root / "server.js",
        ".next/static": build_root / ".next" / "static",
    }
    missing = [label for label, path in required.items() if not path.exists()]
    if missing:
        return fail(
            "standalone-build",
            "The build output is missing required standalone artefacts.",
            evidence={"missing": ", ".join(missing), "buildRoot": str(build_root)},
            remediation=(
                "Copy .next/standalone, then .next/static and public into it. server.js does not "
                "include either, and the site cannot serve assets without them."
            ),
        )

    return passed(
        "standalone-build",
        "The build output contains server.js and the static assets.",
        evidence={"buildRoot": str(build_root)},
    )


def check_snapshot_freshness(context: CheckContext) -> CheckResult:
    """
    The snapshot must still describe the server the plan will be applied to.

    Age alone is a WARN. A *changed* server is a FAIL, because every rollback record in the plan
    assumes a known prior state — and if that assumption is already false, unwinding would restore
    something that was never there.

    "Changed" is decided by comparing `InventorySnapshot.change_token` against the token recorded
    when the plan was built. The comparison happens only when a caller supplies that earlier
    token: on the first preflight pass no plan exists, so there is nothing to have changed since,
    and this check reports age alone. Age and change are genuinely separate findings — a snapshot
    can be four seconds old and already wrong, and an hour old and still exact.

    TAGS: safety, preflight, staleness, drift-detection, change-token, rollback, planning
    """
    observed = context.snapshot.change_token
    expected = (context.plan_change_token or "").strip()
    if expected and expected != observed:
        return fail(
            "snapshot-freshness",
            "The server has changed since this plan was built.",
            evidence={"planToken": expected[:12], "serverToken": observed[:12]},
            remediation=(
                "A site, binding, application pool, global module or the ARR proxy switch is no "
                "longer as the plan assumed. Every rollback record in the plan describes a prior "
                "state that is already false, so the plan is discarded rather than applied. "
                "Refresh the inventory and build a new plan."
            ),
        )

    age = context.snapshot_age_seconds
    if age is None:
        return warn(
            "snapshot-freshness",
            "The snapshot carries no collection timestamp, so its age is unknown.",
            remediation="Re-run the inventory immediately before applying.",
        )

    minutes = age / 60
    if age > FRESHNESS_WARN_SECONDS:
        return warn(
            "snapshot-freshness",
            f"The snapshot is {minutes:.0f} minutes old.",
            evidence={"ageMinutes": f"{minutes:.0f}", "serverToken": observed[:12]},
            remediation=(
                "Refresh before applying. The plan is computed from this picture of the server, "
                "and anything that changed since is invisible to it."
            ),
        )

    return passed(
        "snapshot-freshness",
        f"The snapshot is {minutes:.0f} minute(s) old.",
        evidence={"ageMinutes": f"{minutes:.0f}", "serverToken": observed[:12]},
    )


def check_ownership_drift(context: CheckContext) -> CheckResult:
    """
    Tool-owned objects must still look the way the registry recorded them.

    Drift on an object this plan will touch is a FAIL: the rollback records assume a known prior
    state. Drift elsewhere is a WARN — somebody edited one of our sites by hand, which is
    information the operator should have rather than something to silently correct.

    TAGS: safety, preflight, drift-detection, ownership-registry, rollback
    """
    findings = context.ownership.detect_drift(context.snapshot)
    if not findings:
        return passed(
            "ownership-drift",
            f"All {len(context.ownership)} tool-owned deployment(s) match the server.",
        )

    target = (context.spec.site_name or "").strip().casefold()
    touched = [item for item in findings if item.site_name.strip().casefold() == target]
    others = [item for item in findings if item not in touched]

    if touched:
        return fail(
            "ownership-drift",
            "The site this deployment targets has changed outside quayside.",
            evidence={f"drift{index}": item.summary for index, item in enumerate(touched, 1)},
            remediation=(
                "Rollback records assume a known prior state. Refresh the inventory and review "
                "what changed before deploying over it."
            ),
        )

    return warn(
        "ownership-drift",
        f"{len(others)} tool-owned object(s) this deployment does not touch have drifted.",
        evidence={f"drift{index}": item.summary for index, item in enumerate(others, 1)},
        remediation="Somebody edited them by hand. Nothing here blocks this deployment.",
    )
