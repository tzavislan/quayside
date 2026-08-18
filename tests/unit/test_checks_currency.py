"""
The five checks that catch a deployment being correct and still wrong.

Nothing collides, the machine is capable, the transport is honest — and the disk fills halfway
through the extract, or the build being shipped has no entry point, or the server changed while
the operator was reading the plan. Each of these catches one of those.

`snapshot-freshness` and `ownership-drift` are the two worth understanding, and they fail for the
same underlying reason: every rollback record in a plan assumes a known prior state. If the server
already differs from the picture the plan was computed against, unwinding restores something that
was never there. That is why drift on the site being deployed is a FAIL while drift anywhere else
is only a WARN.

TAGS: unit-tests, safety, preflight, disk, capacity, arr, standalone, snapshot, drift-detection
LINKS:
- src/quayside/core/safety/checks/currency.py — the module under test
- src/quayside/core/safety/ownership.py — detect_drift, which ownership-drift reports on
- src/quayside/core/models/project.py — NextProject, what standalone-build inspects
- tests/fixtures/inventory/crowded_server.json — the real server: 25 GiB free, ARR on, six proxies
- docs/safety-model.md — section 3, "Capacity, coexistence, payload, and currency"
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from quayside.core.inventory import parse_inventory
from quayside.core.models import (
    ArrState,
    CheckResult,
    DeploymentRecord,
    DeploymentSpec,
    GateId,
    HostingPattern,
    InventorySnapshot,
    NextProject,
    PackageManager,
    Severity,
)
from quayside.core.safety.checks.base import CheckContext
from quayside.core.safety.checks.currency import (
    FRESHNESS_WARN_SECONDS,
    HEADROOM_BYTES,
    check_arr_dormant_rules,
    check_disk_space,
    check_ownership_drift,
    check_snapshot_freshness,
    check_standalone_build,
)
from quayside.core.safety.ownership import OwnershipRegistry

SERVER = "vps-1"
DEPLOY_ROOT = Path(r"C:\sites\zavventures")
GIB = 1024**3

# What the collector really reported for C: on the target machine.
FREE_BYTES = 26_964_684_800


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


def make_spec(
    *, site_name: str = "zavventures", deploy_root: Path = DEPLOY_ROOT
) -> DeploymentSpec:
    """
    The request under test.

    TAGS: unit-tests, fixtures, deployment-spec
    """
    return DeploymentSpec(
        server_profile_id=SERVER,
        site_name=site_name,
        app_pool_name="zavventures-pool",
        deploy_root=deploy_root,
    )


def make_context(
    snapshot: InventorySnapshot,
    *,
    spec: DeploymentSpec | None = None,
    ownership: OwnershipRegistry | None = None,
    project: NextProject | None = None,
    artifact_size_bytes: int = 0,
    build_root: Path | None = None,
    plan_change_token: str = "",
) -> CheckContext:
    """
    A context around one snapshot, with only the fields these five checks read.

    TAGS: unit-tests, fixtures, preflight
    """
    return CheckContext(
        spec=spec or make_spec(),
        snapshot=snapshot,
        ownership=ownership or OwnershipRegistry(SERVER),
        project=project,
        artifact_size_bytes=artifact_size_bytes,
        build_root=build_root,
        plan_change_token=plan_change_token,
    )


def evidence(result: CheckResult) -> dict[str, str]:
    """
    A result's evidence rows as a mapping, so a test can name one fact instead of matching prose.

    TAGS: unit-tests, evidence, preflight
    """
    return {row.label: row.detail for row in result.evidence}


def evidence_text(result: CheckResult) -> str:
    """
    Every evidence detail joined, for asserting a fact was reported without fixing its key.

    TAGS: unit-tests, evidence, preflight
    """
    return " | ".join(row.detail for row in result.evidence)


# --------------------------------------------------------------------------------------
# disk-space
# --------------------------------------------------------------------------------------


def test_ample_free_space_passes(snapshot: InventorySnapshot) -> None:
    """
    25 GiB free against a 1 GiB payload: comfortably past both the hard floor and the headroom.

    TAGS: unit-tests, preflight, disk, capacity
    """
    result = check_disk_space(make_context(snapshot, artifact_size_bytes=1 * GIB))
    assert result.severity is Severity.PASS


def test_space_below_four_times_the_payload_warns(snapshot: InventorySnapshot) -> None:
    """
    Enough for this deploy, not enough for retained releases to accumulate behind it.

    TAGS: unit-tests, preflight, disk, capacity, retention
    """
    result = check_disk_space(make_context(snapshot, artifact_size_bytes=8 * GIB))

    assert result.severity is Severity.WARN
    assert "retention" in result.remediation.casefold()


def test_space_below_the_hard_floor_fails(snapshot: InventorySnapshot) -> None:
    """
    The floor is payload x2 plus headroom: the archive, the tree it unpacks into, and room for
    logs and the retained previous release.

    Running out mid-extract leaves a half-unpacked release, possibly after the site has already
    been repointed at it — far more expensive to recover from than a refusal up front.

    TAGS: unit-tests, preflight, disk, capacity, veto
    """
    payload = (FREE_BYTES - HEADROOM_BYTES) // 2 + GIB
    result = check_disk_space(make_context(snapshot, artifact_size_bytes=payload))

    assert result.severity is Severity.FAIL
    assert evidence(result)["required"]


def test_an_unmeasured_payload_warns(snapshot: InventorySnapshot) -> None:
    """
    Free space is knowable, the requirement is not. That is a gap to report, not a verdict.

    TAGS: unit-tests, preflight, disk, capacity, partial-data
    """
    result = check_disk_space(make_context(snapshot))

    assert result.severity is Severity.WARN
    assert evidence(result)["free"].endswith("GiB")


def test_a_drive_the_collector_never_saw_warns(snapshot: InventorySnapshot) -> None:
    """
    The fixture reports only C:. A deploy root on D: is unverifiable rather than known-bad.

    TAGS: unit-tests, preflight, disk, partial-data
    """
    spec = make_spec(deploy_root=Path(r"D:\sites\zavventures"))
    result = check_disk_space(make_context(snapshot, spec=spec, artifact_size_bytes=1 * GIB))

    assert result.severity is Severity.WARN
    assert "D:" in result.message


# --------------------------------------------------------------------------------------
# arr-dormant-rules
# --------------------------------------------------------------------------------------


def test_arr_absent_passes(snapshot: InventorySnapshot) -> None:
    """
    ARR not installed is the simplest possible answer, and the collector's own probe reports its
    absence as an "Unknown config section" error rather than as a crash.

    TAGS: unit-tests, preflight, arr
    """
    result = check_arr_dormant_rules(make_context(replace(snapshot, arr=ArrState())))
    assert result.severity is Severity.PASS


def test_arr_already_enabled_passes_and_counts_what_depends_on_it(
    snapshot: InventorySnapshot,
) -> None:
    """
    On the real server the proxy is already on and six sites rely on it. This deployment changes
    no ARR setting, so there is nothing to warn about — but the count belongs in the evidence,
    because it is the blast radius of anything that ever turns the switch back off.

    TAGS: unit-tests, preflight, arr, reverse-proxy, server-global
    """
    result = check_arr_dormant_rules(make_context(snapshot))

    assert result.severity is Severity.PASS
    assert evidence(result)["proxyEnabled"] == "true"
    assert evidence(result)["proxiedSites"] == "6"


def test_arr_installed_but_dormant_warns_and_enumerates_every_rule(
    snapshot: InventorySnapshot,
) -> None:
    """
    One checkbox activates every absolute-URL rewrite rule on every site at once.

    Nobody remembers what is in a `web.config` they last edited years ago, so the warning lists
    them by owning site rather than reporting a count. This deployment does not enable the proxy;
    the list is here for whoever eventually considers it.

    TAGS: unit-tests, preflight, arr, rewrite, reverse-proxy, server-global
    """
    dormant = replace(snapshot, arr=ArrState(installed=True, proxy_enabled=False))
    result = check_arr_dormant_rules(make_context(dormant))

    expected = [
        site.name
        for site in snapshot.sites
        if site.web_config is not None
        and site.web_config.detected_pattern is HostingPattern.ARR_PROXY
    ]
    assert result.severity is Severity.WARN
    assert len(result.evidence) == len(expected) == 6
    for name in expected:
        assert name in evidence_text(result)


def test_arr_dormant_with_no_rewrite_rules_passes(snapshot: InventorySnapshot) -> None:
    """
    Installed and switched off, with nothing that a switch-on would wake.

    TAGS: unit-tests, preflight, arr
    """
    quiet = replace(snapshot, arr=ArrState(installed=True, proxy_enabled=False), sites=())
    assert check_arr_dormant_rules(make_context(quiet)).severity is Severity.PASS


@pytest.mark.parametrize(
    "arr",
    [
        ArrState(),
        ArrState(installed=True, proxy_enabled=False),
        ArrState(installed=True, proxy_enabled=True),
    ],
)
def test_arr_never_produces_a_failure_in_any_state(
    snapshot: InventorySnapshot, arr: ArrState
) -> None:
    """
    This check reports; it does not refuse, in any ARR state and with any gate granted.

    The safety model used to describe a FAIL here — a plan enabling the proxy without the
    ARR_PROXY_ENABLE gate — which preflight cannot produce, because it is a pure function of a
    spec and a snapshot and runs before the planner. That tripwire lives in the planner instead:
    `build_plan` raises `PlanError` for any step requesting the gate, so a regression fails to
    produce a plan at all. This test pins the reconciliation so the unreachable branch cannot
    quietly reappear.

    TAGS: unit-tests, preflight, arr, gate, server-global, regression
    """
    gated = frozenset({GateId.ARR_PROXY_ENABLE.value})
    context = replace(make_context(replace(snapshot, arr=arr)), confirmed_gates=gated)

    assert check_arr_dormant_rules(context).severity is not Severity.FAIL


# --------------------------------------------------------------------------------------
# standalone-build
# --------------------------------------------------------------------------------------


def make_project(root: Path, *, standalone: bool = True) -> NextProject:
    """
    A local Next.js project, configured for standalone output or deliberately not.

    TAGS: unit-tests, fixtures, nextjs, project
    """
    return NextProject(
        root=root,
        package_manager=PackageManager.PNPM,
        has_standalone_output=standalone,
        next_config_path=root / "next.config.mjs",
        name="zavventures",
    )


def make_build_output(root: Path, *, entry: bool = True, static: bool = True) -> Path:
    """
    A directory shaped like an assembled standalone tree, optionally missing a required part.

    TAGS: unit-tests, fixtures, nextjs, standalone, build
    """
    root.mkdir(parents=True, exist_ok=True)
    if entry:
        (root / "server.js").write_text("require('./.next/server')\n", encoding="utf-8")
    if static:
        (root / ".next" / "static").mkdir(parents=True, exist_ok=True)
    return root


def test_no_project_fails(snapshot: InventorySnapshot) -> None:
    """
    Nothing to inspect is not the same as nothing wrong.

    TAGS: unit-tests, preflight, standalone, build, partial-data
    """
    assert check_standalone_build(make_context(snapshot)).severity is Severity.FAIL


def test_a_project_without_standalone_output_fails(
    snapshot: InventorySnapshot, tmp_path: Path
) -> None:
    """
    A default `next build` never emits `server.js`, so the deployed site has no entry point to
    start — and reports no error until the first request arrives.

    TAGS: unit-tests, preflight, standalone, nextjs, build, veto
    """
    project = make_project(tmp_path, standalone=False)
    result = check_standalone_build(make_context(snapshot, project=project))

    assert result.severity is Severity.FAIL
    assert 'output: "standalone"' in result.remediation


def test_a_standalone_project_with_no_build_to_inspect_warns(
    snapshot: InventorySnapshot, tmp_path: Path
) -> None:
    """
    Configured correctly, but nothing has been built yet for this check to look at.

    TAGS: unit-tests, preflight, standalone, build
    """
    result = check_standalone_build(make_context(snapshot, project=make_project(tmp_path)))
    assert result.severity is Severity.WARN


@pytest.mark.parametrize(
    ("entry", "static", "missing"),
    [(False, True, "server.js"), (True, False, ".next/static"), (False, False, "server.js")],
)
def test_an_incomplete_build_tree_fails(
    snapshot: InventorySnapshot,
    tmp_path: Path,
    entry: bool,
    static: bool,
    missing: str,
) -> None:
    """
    `server.js` carries neither the static assets nor `public`, so both have to be copied in
    after the standalone tree is assembled. A tree missing either one deploys and then cannot
    serve.

    TAGS: unit-tests, preflight, standalone, nextjs, build, veto
    """
    build_root = make_build_output(tmp_path / "payload", entry=entry, static=static)
    context = make_context(snapshot, project=make_project(tmp_path), build_root=build_root)
    result = check_standalone_build(context)

    assert result.severity is Severity.FAIL
    assert missing in evidence(result)["missing"]


def test_a_complete_build_tree_passes(snapshot: InventorySnapshot, tmp_path: Path) -> None:
    """
    TAGS: unit-tests, preflight, standalone, nextjs, build
    """
    build_root = make_build_output(tmp_path / "payload")
    context = make_context(snapshot, project=make_project(tmp_path), build_root=build_root)

    assert check_standalone_build(context).severity is Severity.PASS


# --------------------------------------------------------------------------------------
# snapshot-freshness
# --------------------------------------------------------------------------------------


def test_a_snapshot_taken_moments_ago_passes(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, snapshot, timestamp
    """
    fresh = replace(snapshot, collected_at=datetime.now(timezone.utc))
    result = check_snapshot_freshness(make_context(fresh))

    assert result.severity is Severity.PASS
    assert evidence(result)["ageMinutes"] == "0"


def test_a_snapshot_past_the_threshold_warns(snapshot: InventorySnapshot) -> None:
    """
    The plan is computed from this picture of the server; anything that changed since is invisible
    to it. Age alone is a warning rather than a refusal because the operator can refresh.

    TAGS: unit-tests, preflight, snapshot, timestamp
    """
    stale_at = datetime.now(timezone.utc) - timedelta(seconds=FRESHNESS_WARN_SECONDS + 60)
    result = check_snapshot_freshness(make_context(replace(snapshot, collected_at=stale_at)))

    assert result.severity is Severity.WARN
    assert int(evidence(result)["ageMinutes"]) >= FRESHNESS_WARN_SECONDS // 60


def test_the_committed_fixture_is_old_enough_to_warn(snapshot: InventorySnapshot) -> None:
    """
    A recorded snapshot replayed from disk is, by definition, not a current picture of a server.

    TAGS: unit-tests, preflight, snapshot, fixtures, timestamp
    """
    assert check_snapshot_freshness(make_context(snapshot)).severity is Severity.WARN


def test_a_snapshot_with_no_collection_time_warns(snapshot: InventorySnapshot) -> None:
    """
    An age that cannot be computed is not an age of zero.

    TAGS: unit-tests, preflight, snapshot, timestamp, defensive
    """
    undated = replace(snapshot, collected_at=None)
    assert check_snapshot_freshness(make_context(undated)).severity is Severity.WARN


# --------------------------------------------------------------------------------------
# snapshot-freshness: the change token
# --------------------------------------------------------------------------------------


def test_the_change_token_is_stable_across_two_reads_of_one_server(
    snapshot: InventorySnapshot,
) -> None:
    """
    Nothing about the server moved, so the token must not either — a token that changes on its own
    would discard every plan, which is the one failure mode that gets a safety check switched off.

    TAGS: unit-tests, snapshot, change-token, drift-detection
    """
    assert snapshot.change_token == replace(snapshot).change_token


def test_a_matching_token_leaves_only_the_age_verdict(snapshot: InventorySnapshot) -> None:
    """
    An hour-old snapshot of a server that has not changed is still a warning about its age. Age
    and change are separate questions and this check answers both, in that order of severity.

    TAGS: unit-tests, preflight, snapshot, change-token, timestamp
    """
    result = check_snapshot_freshness(
        make_context(snapshot, plan_change_token=snapshot.change_token)
    )

    assert result.severity is Severity.WARN
    assert "old" in result.message


@pytest.mark.parametrize(
    ("label", "mutate"),
    [
        ("a site was stopped", lambda snap: replace(snap, sites=snap.sites[1:])),
        ("a pool disappeared", lambda snap: replace(snap, app_pools=snap.app_pools[1:])),
        ("ARR was switched on", lambda snap: replace(snap, arr=ArrState(installed=True))),
        ("a module was removed", lambda snap: replace(snap, global_modules=())),
    ],
)
def test_a_server_that_changed_under_the_plan_fails(
    snapshot: InventorySnapshot, label: str, mutate: object
) -> None:
    """
    The FAIL that the safety model has always described and the code could not produce, because
    nothing carried a token to compare against.

    It is a FAIL rather than a WARN for a specific reason: every rollback record in the plan
    describes a prior state, and if that state is already false the unwind restores something
    that was never there. Discarding the plan is cheaper than an unwind that makes things worse.

    TAGS: unit-tests, preflight, snapshot, change-token, rollback, veto, regression
    """
    changed = mutate(snapshot)  # type: ignore[operator]
    result = check_snapshot_freshness(
        make_context(changed, plan_change_token=snapshot.change_token)
    )

    assert result.severity is Severity.FAIL, label
    assert evidence(result)["planToken"] != evidence(result)["serverToken"]
    assert "discarded" in result.remediation


# --------------------------------------------------------------------------------------
# ownership-drift
# --------------------------------------------------------------------------------------


def registry_owning(*site_names: str) -> OwnershipRegistry:
    """
    A registry claiming one deployment per name, each with its own pool and root.

    TAGS: unit-tests, fixtures, ownership-registry
    """
    registry = OwnershipRegistry(SERVER)
    for name in site_names:
        registry = registry.claim(
            DeploymentRecord(
                server_profile_id=SERVER,
                site_name=name,
                app_pool_name=f"{name}-pool",
                deploy_root=Path(r"C:\sites") / name,
            )
        )
    return registry


def test_a_registry_that_claims_nothing_passes(snapshot: InventorySnapshot) -> None:
    """
    A first deployment onto a server this tool has never touched has nothing to drift from.

    TAGS: unit-tests, preflight, drift-detection, ownership-registry
    """
    result = check_ownership_drift(make_context(snapshot))
    assert result.severity is Severity.PASS


def test_drift_on_the_site_being_deployed_fails(snapshot: InventorySnapshot) -> None:
    """
    Somebody removed the site this plan is about to redeploy over.

    The rollback records in that plan describe restoring a state that no longer exists, so the
    plan is refused rather than applied and unwound onto a fiction.

    TAGS: unit-tests, preflight, drift-detection, ownership-registry, rollback, veto
    """
    context = make_context(snapshot, ownership=registry_owning("zavventures"))
    result = check_ownership_drift(context)

    assert result.severity is Severity.FAIL
    assert "zavventures" in evidence_text(result)
    assert "prior state" in result.remediation


def test_drift_elsewhere_warns_without_blocking(snapshot: InventorySnapshot) -> None:
    """
    Somebody edited a different tool-owned site by hand. That is information the operator should
    have, not a reason to refuse an unrelated deployment — and never something to correct silently.

    TAGS: unit-tests, preflight, drift-detection, ownership-registry
    """
    context = make_context(snapshot, ownership=registry_owning("some-other-deployment"))
    result = check_ownership_drift(context)

    assert result.severity is Severity.WARN
    assert "some-other-deployment" in evidence_text(result)


def test_drift_on_the_target_outranks_drift_elsewhere(snapshot: InventorySnapshot) -> None:
    """
    Both kinds present at once resolves to the refusal, not to the warning.

    TAGS: unit-tests, preflight, drift-detection, severity, ordering
    """
    both = registry_owning("zavventures", "some-other-deployment")
    assert check_ownership_drift(make_context(snapshot, ownership=both)).severity is Severity.FAIL
