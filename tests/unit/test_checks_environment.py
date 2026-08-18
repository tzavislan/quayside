"""
The five checks that decide whether this server can be worked on, and whether it can be believed.

These run first for a reason, and the reason is what most of these assertions are about. An
unelevated session reports a server with no sites; a PowerShell 7 session reports deserialized
objects with fields quietly missing; a PTY-allocated SSH channel reports success for commands that
failed. In every one of those cases the later thirteen checks agree that the coast is clear — on
fiction. So the cases that get the most attention here are the ones where the *wrong* verdict is a
pass: elevation absent, edition Core, exit codes swallowed.

TAGS: unit-tests, safety, preflight, elevation, powershell, transport, openssh, exit-code, tar
LINKS:
- src/quayside/core/safety/checks/environment.py — the module under test
- src/quayside/core/safety/checks/base.py — CheckContext, the closed set of facts a check may read
- tests/fixtures/inventory/crowded_server.json — the nine-site server these are driven from
- docs/safety-model.md — section 3, "Environment and transport", the WARN/FAIL spec asserted here
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from quayside.core.inventory import parse_inventory
from quayside.core.models import (
    CheckResult,
    CollectorInfo,
    DeploymentSpec,
    InventorySnapshot,
    Severity,
)
from quayside.core.safety.checks.base import CheckContext
from quayside.core.safety.checks.environment import (
    INTERACTIVE_LATENCY_SECONDS,
    check_elevation,
    check_iis_present,
    check_ps_edition,
    check_tar_present,
    check_transport_health,
)
from quayside.core.safety.ownership import OwnershipRegistry

SERVER = "vps-1"

# What a controller reports back after a successful connection test: the nonce came home, a
# command with a known non-zero exit reported non-zero, and a non-ASCII string survived.
HEALTHY_PROBE = {
    "exitCodeFidelity": "ok",
    "nonce": "qs-4f2a91",
    "nonceEcho": "qs-4f2a91",
    "unicode": "café-Ω",
    "unicodeEcho": "café-Ω",
    "latencySeconds": "0.12",
}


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


def make_context(snapshot: InventorySnapshot, **overrides: object) -> CheckContext:
    """
    A context around one snapshot, with everything these five checks ignore left at its default.

    TAGS: unit-tests, fixtures, preflight
    """
    spec = DeploymentSpec(
        server_profile_id=SERVER,
        site_name="zavventures",
        app_pool_name="zavventures-pool",
        deploy_root=Path(r"C:\sites\zavventures"),
    )
    return CheckContext(
        spec=spec,
        snapshot=snapshot,
        ownership=OwnershipRegistry(SERVER),
        **overrides,  # type: ignore[arg-type]
    )


def evidence(result: CheckResult) -> dict[str, str]:
    """
    A result's evidence rows as a mapping, so a test can name one fact instead of matching prose.

    TAGS: unit-tests, evidence, preflight
    """
    return {row.label: row.detail for row in result.evidence}


def with_system(snapshot: InventorySnapshot, **fields: object) -> InventorySnapshot:
    """
    The same snapshot with some of its SystemInfo replaced.

    TAGS: unit-tests, fixtures, snapshot
    """
    return replace(snapshot, system=replace(snapshot.system, **fields))  # type: ignore[arg-type]


# --------------------------------------------------------------------------------------
# elevation
# --------------------------------------------------------------------------------------


def test_an_elevated_collector_block_passes(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, elevation
    """
    result = check_elevation(make_context(snapshot))
    assert result.severity is Severity.PASS
    assert result.name == "elevation"


def test_an_unelevated_collector_block_fails(snapshot: InventorySnapshot) -> None:
    """
    The case this check exists for: a snapshot cached under one account and replayed under another.

    A partial snapshot is indistinguishable from an empty server, so every collision check below
    would pass on it. That makes a wrong PASS here the single most expensive verdict in the suite.

    TAGS: unit-tests, preflight, elevation, safety, veto
    """
    unelevated = CollectorInfo(
        script_version="1.0.0",
        ran_as="WIN-EXAMPLE01\\deploy",
        is_elevated=False,
    )
    result = check_elevation(make_context(replace(snapshot, collector=unelevated)))

    assert result.severity is Severity.FAIL
    assert evidence(result)["elevated"] == "false"
    assert evidence(result)["ranAs"] == "WIN-EXAMPLE01\\deploy"
    assert result.remediation


def test_a_snapshot_with_no_collector_block_fails(snapshot: InventorySnapshot) -> None:
    """
    Elevation that cannot be confirmed is not elevation.

    TAGS: unit-tests, preflight, elevation, partial-data
    """
    result = check_elevation(make_context(replace(snapshot, collector=None)))
    assert result.severity is Severity.FAIL


# --------------------------------------------------------------------------------------
# ps-edition
# --------------------------------------------------------------------------------------


def test_windows_powershell_5_1_passes(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, powershell, version
    """
    result = check_ps_edition(make_context(snapshot))
    assert result.severity is Severity.PASS
    assert evidence(result)["edition"] == "Desktop"


def test_powershell_core_fails_even_when_the_version_reads_five(
    snapshot: InventorySnapshot,
) -> None:
    """
    Edition alone is disqualifying, independently of the version number beside it.

    Under PowerShell 7 the IIS modules load through the WinPSCompatSession shim and hand back
    deserialized objects with a broken `IIS:` drive. Nothing raises, so a check that trusted the
    version string would let quietly wrong inventory data through.

    TAGS: unit-tests, preflight, powershell, powershell-quirk, veto
    """
    core = with_system(snapshot, powershell_edition="Core", powershell_version="5.1.26100.2161")
    result = check_ps_edition(make_context(core))

    assert result.severity is Severity.FAIL
    assert evidence(result)["edition"] == "Core"
    assert "pwsh" in result.remediation


def test_powershell_seven_fails_even_when_the_edition_reads_desktop(
    snapshot: InventorySnapshot,
) -> None:
    """
    And the version alone is disqualifying too, independently of the edition beside it.

    TAGS: unit-tests, preflight, powershell, version, veto
    """
    seven = with_system(snapshot, powershell_edition="Desktop", powershell_version="7.4.1")
    result = check_ps_edition(make_context(seven))

    assert result.severity is Severity.FAIL
    assert evidence(result)["version"] == "7.4.1"


@pytest.mark.parametrize("version", ["7.4.1", "6.2.4", "4.0", "2.0"])
def test_any_major_version_other_than_five_fails(
    snapshot: InventorySnapshot, version: str
) -> None:
    """
    TAGS: unit-tests, preflight, powershell, version
    """
    result = check_ps_edition(make_context(with_system(snapshot, powershell_version=version)))
    assert result.severity is Severity.FAIL


def test_powershell_5_0_warns(snapshot: InventorySnapshot) -> None:
    """
    5.0 is untested rather than known-broken, which is exactly what WARN is for.

    TAGS: unit-tests, preflight, powershell, version
    """
    result = check_ps_edition(make_context(with_system(snapshot, powershell_version="5.0.10586")))
    assert result.severity is Severity.WARN
    assert evidence(result)["version"] == "5.0.10586"


def test_an_unreported_powershell_version_fails(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, powershell, partial-data
    """
    result = check_ps_edition(make_context(with_system(snapshot, powershell_version="")))
    assert result.severity is Severity.FAIL


# --------------------------------------------------------------------------------------
# iis-present
# --------------------------------------------------------------------------------------


def test_iis_present_passes_on_a_server_running_nine_sites(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, iis
    """
    result = check_iis_present(make_context(snapshot))
    assert result.severity is Severity.PASS
    assert evidence(result)["iisVersion"] == "Version 10.0"
    assert int(evidence(result)["globalModules"]) == len(snapshot.global_modules)


def test_no_iis_version_and_no_modules_fails(snapshot: InventorySnapshot) -> None:
    """
    Both signals absent is the only shape that means "the role is not installed".

    TAGS: unit-tests, preflight, iis
    """
    bare = replace(with_system(snapshot, iis_version=""), global_modules=())
    result = check_iis_present(make_context(bare))

    assert result.severity is Severity.FAIL
    assert "install" in result.remediation.casefold()


def test_modules_without_a_reported_version_still_passes(snapshot: InventorySnapshot) -> None:
    """
    A missing version string is a gap in the collector's output, not a missing web server.

    TAGS: unit-tests, preflight, iis, defensive
    """
    result = check_iis_present(make_context(with_system(snapshot, iis_version="")))
    assert result.severity is Severity.PASS


# --------------------------------------------------------------------------------------
# transport-health
# --------------------------------------------------------------------------------------


def test_a_clean_probe_passes(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, transport
    """
    result = check_transport_health(make_context(snapshot, transport_probe=HEALTHY_PROBE))
    assert result.severity is Severity.PASS


def test_a_swallowed_exit_code_fails(snapshot: InventorySnapshot) -> None:
    """
    The PTY trap, and the most dangerous single condition the transport layer has.

    Windows OpenSSH plus paramiko reports exit status 0 for every command when a PTY is allocated.
    A deploy over such a channel reports success for every step that failed, including the ones
    that half-created IIS objects — so this must be a FAIL, never a WARN, and the remediation has
    to name the cause rather than leave the operator guessing.

    TAGS: unit-tests, preflight, transport, ssh, openssh, exit-code, veto
    """
    probe = dict(HEALTHY_PROBE, exitCodeFidelity="swallowed", expectedExitCode="7")
    result = check_transport_health(make_context(snapshot, transport_probe=probe))

    assert result.severity is Severity.FAIL
    assert evidence(result)["expected"] == "7"
    assert "PTY" in result.remediation


@pytest.mark.parametrize("fidelity", ["", "swallowed", "unknown", "OK", "ok "])
def test_only_the_exact_fidelity_token_is_accepted(
    snapshot: InventorySnapshot, fidelity: str
) -> None:
    """
    Anything but a literal "ok" means the channel was not proved able to report a failure.

    TAGS: unit-tests, preflight, transport, exit-code, veto
    """
    probe = dict(HEALTHY_PROBE, exitCodeFidelity=fidelity)
    assert check_transport_health(
        make_context(snapshot, transport_probe=probe)
    ).severity is Severity.FAIL


def test_a_mismatched_nonce_fails(snapshot: InventorySnapshot) -> None:
    """
    Something is rewriting the command stream; nothing about the channel can be trusted after that.

    TAGS: unit-tests, preflight, transport, veto
    """
    probe = dict(HEALTHY_PROBE, nonceEcho="qs-000000")
    result = check_transport_health(make_context(snapshot, transport_probe=probe))

    assert result.severity is Severity.FAIL
    assert evidence(result)["received"] == "qs-000000"


def test_a_mangled_non_ascii_round_trip_warns(snapshot: InventorySnapshot) -> None:
    """
    The UTF-8 preamble is not taking effect: names get mangled, but commands still run and report.

    TAGS: unit-tests, preflight, transport, encoding
    """
    probe = dict(HEALTHY_PROBE, unicodeEcho="caf?-O")
    result = check_transport_health(make_context(snapshot, transport_probe=probe))
    assert result.severity is Severity.WARN


def test_latency_above_the_interactive_threshold_warns(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, transport, timing
    """
    slow = f"{INTERACTIVE_LATENCY_SECONDS + 1.5:.2f}"
    probe = dict(HEALTHY_PROBE, latencySeconds=slow)
    result = check_transport_health(make_context(snapshot, transport_probe=probe))

    assert result.severity is Severity.WARN
    assert evidence(result)["latencySeconds"] == slow


def test_latency_at_the_threshold_still_passes(snapshot: InventorySnapshot) -> None:
    """
    The boundary is exclusive, so a channel sitting exactly on it is not reported.

    TAGS: unit-tests, preflight, transport, timing
    """
    probe = dict(HEALTHY_PROBE, latencySeconds=f"{INTERACTIVE_LATENCY_SECONDS:.2f}")
    assert check_transport_health(
        make_context(snapshot, transport_probe=probe)
    ).severity is Severity.PASS


def test_no_probe_at_all_warns(snapshot: InventorySnapshot) -> None:
    """
    Unverified is not the same as broken — but it is not the same as verified either.

    TAGS: unit-tests, preflight, transport, partial-data
    """
    result = check_transport_health(make_context(snapshot))
    assert result.severity is Severity.WARN


# --------------------------------------------------------------------------------------
# tar-present
# --------------------------------------------------------------------------------------


def test_tar_present_passes(snapshot: InventorySnapshot) -> None:
    """
    TAGS: unit-tests, preflight, tar
    """
    result = check_tar_present(make_context(snapshot))
    assert result.severity is Severity.PASS
    assert evidence(result)["path"].lower().endswith("tar.exe")


def test_tar_absent_warns_rather_than_fails(snapshot: InventorySnapshot) -> None:
    """
    Expand-Archive still works. It is only dramatically slower on a standalone node_modules tree,
    which is thousands of small files — a cost, not a barrier.

    TAGS: unit-tests, preflight, tar, deployment
    """
    result = check_tar_present(make_context(with_system(snapshot, tar_path="")))
    assert result.severity is Severity.WARN
    assert result.remediation
