"""
The port registry: what is free, what collides, and — above all — on what evidence.

Every assertion here is really the same assertion: provenance survives the query. A stale URL ACL
and a live socket both make a port unavailable to a naive check, and telling an operator the wrong
one either blocks a safe deployment or waves through one that takes a neighbour's site down.

TAGS: unit-tests, port-conflict, stale-reservation, stopped-site, excluded-port-range, http-sys
LINKS:
- src/quayside/core/inventory/registry.py — the module under test
- tests/fixtures/inventory/crowded_server.json — nine sites, six proxy targets, a duplicate binding
- src/quayside/core/models/inventory.py — PortClaim.is_live_conflict, the distinction under test
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from quayside.core import errors
from quayside.core.inventory import (
    EPHEMERAL_PORT_FLOOR,
    ConflictKind,
    PortRegistry,
    PortStatus,
    build_port_registry,
    parse_excluded_port_ranges,
    parse_inventory,
    proxy_target_detail,
)
from quayside.core.inventory.classify import ProxyTarget
from quayside.core.models import (
    Binding,
    BindingRequest,
    IisSite,
    PortClaim,
    PortSource,
    RunState,
    SslFlags,
)

FIXTURE = Path("tests/fixtures/inventory/crowded_server.json")
PROXY_PORTS = {3000, 3001, 5000, 5050, 5100, 41236}


@pytest.fixture(scope="module")
def document(repo_root: Path) -> dict[str, Any]:
    return json.loads((repo_root / FIXTURE).read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def snapshot(document: dict[str, Any]):
    return parse_inventory(document, server_profile_id="crowded")


@pytest.fixture(scope="module")
def registry(snapshot, document: dict[str, Any]) -> PortRegistry:
    return build_port_registry(snapshot, excluded_ranges=parse_excluded_port_ranges(document))


def listener(port: int, owner: str = "postgres.exe") -> PortClaim:
    """A live socket held by something that is not HTTP.sys."""
    return PortClaim(
        port=port,
        source=PortSource.TCP_LISTENER,
        owner=owner,
        owner_state=RunState.STARTED,
        detail=f"pid 1234 {owner}",
    )


def url_acl(port: int) -> PortClaim:
    """A reservation with nothing behind it."""
    return PortClaim(
        port=port,
        source=PortSource.URL_ACL,
        owner="BUILTIN\\Users",
        owner_state=RunState.UNKNOWN,
        detail=f"http://*:{port}/",
    )


def proxy_claim(port: int, owner: str, state: RunState = RunState.STARTED) -> PortClaim:
    """A loopback port a site forwards to, which appears in no other table."""
    target = ProxyTarget(url=f"http://localhost:{port}/", host="localhost", port=port)
    return PortClaim(
        port=port,
        source=PortSource.IIS_BINDING,
        owner=owner,
        owner_state=state,
        detail=proxy_target_detail(target),
    )


def site_with(name: str, state: RunState, *bindings: Binding) -> IisSite:
    """One site carrying the bindings a test needs."""
    return IisSite(
        name=name,
        id=1,
        state=state,
        physical_path="C:\\inetpub\\example",
        app_pool_name="ExamplePool",
        bindings=tuple(bindings),
    )


# ---------------------------------------------------------------------------------------
# Zero, one, many
# ---------------------------------------------------------------------------------------


def test_a_registry_over_nothing_reports_every_port_free() -> None:
    empty = PortRegistry(())

    assert empty.claimed_ports == ()
    assert empty.is_free(8080) is True
    assert empty.claims_for(8080) == ()


def test_a_registry_over_one_claim_reports_that_port_and_no_other() -> None:
    one = PortRegistry((listener(5432),))

    assert one.claimed_ports == (5432,)
    assert one.is_free(5432) is False
    assert one.is_free(5433) is True


def test_a_registry_over_the_whole_fixture_indexes_every_claim(registry: PortRegistry) -> None:
    assert len(registry.claims) == 120
    assert len(registry.claimed_ports) == 41
    assert registry.claimed_ports == tuple(sorted(registry.claimed_ports))


# ---------------------------------------------------------------------------------------
# Live versus reserved — the distinction the whole module exists for
# ---------------------------------------------------------------------------------------


def test_a_stale_url_acl_is_reserved_rather_than_in_use(registry: PortRegistry) -> None:
    # Port 5357 carries a URL ACL and nothing else: claimed on paper, nothing listening.
    assessment = registry.assess(5357)

    assert assessment.status is PortStatus.RESERVED
    assert assessment.status.blocks_binding is False
    assert assessment.live_conflicts == ()
    assert [claim.source for claim in assessment.stale_reservations] == [PortSource.URL_ACL]


def test_a_url_acl_behind_a_live_service_is_not_reported_as_stale(registry: PortRegistry) -> None:
    # WinRM holds 5985 and reserves it. The identical table row means the opposite thing here.
    assessment = registry.assess(5985)

    assert assessment.status is PortStatus.IN_USE
    assert assessment.stale_reservations == ()
    assert any(claim.source is PortSource.URL_ACL for claim in assessment.reservations)


def test_a_live_socket_is_a_hard_conflict(registry: PortRegistry) -> None:
    assessment = registry.assess(5432)

    assert assessment.status is PortStatus.IN_USE
    assert assessment.status.blocks_binding is True
    assert [claim.owner for claim in assessment.live_conflicts] == ["postgres.exe", "postgres.exe"]


def test_every_stale_reservation_on_the_server_is_listable_in_one_go(
    registry: PortRegistry,
) -> None:
    stale = {claim.port for claim in registry.stale_reservations()}

    # WinRM's own reservations are excluded because WinRM is listening behind them.
    assert stale == {2869, 3387, 3392, 5357, 5358, 5986, 8172, 10243, 10245, 10246, 10247}
    assert 5985 not in stale
    assert all(claim.source is PortSource.URL_ACL for claim in registry.stale_reservations())


# ---------------------------------------------------------------------------------------
# A stopped site still owns its port
# ---------------------------------------------------------------------------------------


def test_a_stopped_sites_binding_is_claimed_not_free() -> None:
    stopped = site_with(
        "Alpha.ApiSite",
        RunState.STOPPED,
        Binding(protocol="http", ip="*", port=8081, host_header="api.example.com"),
    )
    claim = PortClaim(
        port=8081,
        source=PortSource.IIS_BINDING,
        owner="Alpha.ApiSite",
        owner_state=RunState.STOPPED,
        detail="binding api.example.com",
    )
    registry = PortRegistry((claim,), sites=(stopped,))

    assessment = registry.assess(8081)

    assert assessment.is_free is False
    assert assessment.status is PortStatus.RESERVED
    assert assessment.configured_claims == (claim,)


def test_a_stopped_site_is_never_proposed_over() -> None:
    claim = PortClaim(
        port=8000,
        source=PortSource.IIS_BINDING,
        owner="Sleeping",
        owner_state=RunState.STOPPED,
        detail="binding sleeping.example.com",
    )
    registry = PortRegistry((claim,))

    # 8000 is the first port the default range would offer, and it is skipped because starting
    # that site would take the port back.
    assert registry.propose_port() == 8001


def test_the_fixture_counts_the_stopped_sites_port_as_claimed(registry: PortRegistry) -> None:
    stopped = [
        claim
        for claim in registry.claims_for(80)
        if claim.owner == "Alpha.ApiSite" and claim.source is PortSource.IIS_BINDING
    ]

    assert stopped
    assert stopped[0].owner_state is RunState.STOPPED
    assert registry.is_free(80) is False


# ---------------------------------------------------------------------------------------
# Proxy targets: ports no table mentions
# ---------------------------------------------------------------------------------------


def test_all_six_proxy_ports_are_reserved(registry: PortRegistry) -> None:
    for port in sorted(PROXY_PORTS):
        assert registry.is_free(port) is False, f"port {port} was reported free"


def test_a_proxy_target_with_its_backend_down_is_still_claimed() -> None:
    registry = PortRegistry((proxy_claim(3000, "GammaWeb"),))

    assessment = registry.assess(3000)

    assert assessment.is_free is False
    assert assessment.status is PortStatus.RESERVED
    assert assessment.configured_claims[0].owner == "GammaWeb"


def test_taking_a_neighbours_proxy_port_is_refused_even_with_nothing_listening() -> None:
    registry = PortRegistry((proxy_claim(3000, "GammaWeb"),))

    conflicts = registry.conflicts_for(BindingRequest(port=3000, host_header="new.example.com"))

    kinds = [conflict.kind for conflict in conflicts]
    assert ConflictKind.PROXY_TARGET in kinds
    assert any(conflict.blocks_binding for conflict in conflicts)
    assert conflicts[0].site_name == "GammaWeb"


def test_a_proxy_port_reports_both_the_forward_and_the_listener(registry: PortRegistry) -> None:
    conflicts = registry.conflicts_for(BindingRequest(port=3000, host_header="new.example.com"))

    kinds = {conflict.kind for conflict in conflicts}
    assert kinds == {ConflictKind.PROXY_TARGET, ConflictKind.FOREIGN_LISTENER}
    assert all(conflict.blocks_binding for conflict in conflicts)


# ---------------------------------------------------------------------------------------
# Proposed bindings
# ---------------------------------------------------------------------------------------


def test_the_duplicate_binding_is_detected_and_names_both_sites(registry: PortRegistry) -> None:
    request = BindingRequest(port=80, host_header="api.alpha-example.com")

    conflicts = registry.conflicts_for(request)

    duplicates = [c for c in conflicts if c.kind is ConflictKind.DUPLICATE_BINDING]
    assert {conflict.site_name for conflict in duplicates} == {"Alpha.ApiSite", "AlphaApi"}
    assert all(conflict.blocks_binding for conflict in duplicates)


def test_a_duplicate_of_a_stopped_sites_binding_still_blocks(registry: PortRegistry) -> None:
    # This is the hazard the fixture was kept for: the stopped site cannot be started again
    # while another site holds the same host header on the same port.
    request = BindingRequest(port=80, host_header="api.alpha-example.com")

    stopped = [
        conflict
        for conflict in registry.conflicts_for(request)
        if conflict.kind is ConflictKind.DUPLICATE_BINDING
        and conflict.site_state is RunState.STOPPED
    ]

    assert len(stopped) == 1
    assert stopped[0].blocks_binding is True


def test_sharing_a_port_with_a_distinct_host_header_is_not_a_conflict(
    registry: PortRegistry,
) -> None:
    # Nine sites share port 80 on this server. A table that flagged that would be ignored.
    request = BindingRequest(port=80, host_header="brand-new.example.com")

    conflicts = registry.conflicts_for(request)

    assert [conflict for conflict in conflicts if conflict.blocks_binding] == []


def test_an_https_binding_beside_the_existing_ones_is_allowed(registry: PortRegistry) -> None:
    request = BindingRequest(
        port=443,
        protocol="https",
        host_header="brand-new.example.com",
        ssl_flags=SslFlags.SNI,
    )

    assert [c for c in registry.conflicts_for(request) if c.blocks_binding] == []


def test_a_live_listener_that_is_not_http_sys_blocks_the_binding(registry: PortRegistry) -> None:
    conflicts = registry.conflicts_for(BindingRequest(port=5432, host_header="db.example.com"))

    assert [conflict.kind for conflict in conflicts] == [ConflictKind.FOREIGN_LISTENER] * 2
    assert conflicts[0].claim is not None
    assert conflicts[0].claim.owner == "postgres.exe"


def test_http_sys_holding_a_port_is_not_reported_as_a_conflict(registry: PortRegistry) -> None:
    # HTTP.sys fronts 80 and 443 for every IIS site on the box; its claim is the mechanism that
    # makes a shared port work, not a competitor for it.
    assert registry.is_http_sys_fronted(80) is True
    assert registry.is_http_sys_fronted(5432) is False

    conflicts = registry.conflicts_for(BindingRequest(port=80, host_header="fresh.example.com"))

    owners = [conflict.claim.owner for conflict in conflicts if conflict.claim is not None]
    assert "HTTP.sys" not in owners


def test_a_reservation_on_the_requested_port_is_reported_without_blocking(
    registry: PortRegistry,
) -> None:
    conflicts = registry.conflicts_for(BindingRequest(port=5357, host_header="x.example.com"))

    assert [conflict.kind for conflict in conflicts] == [ConflictKind.RESERVATION]
    assert conflicts[0].blocks_binding is False
    assert "nothing listening behind it" in conflicts[0].detail


def test_a_clear_port_produces_no_findings_at_all(registry: PortRegistry) -> None:
    assert registry.conflicts_for(BindingRequest(port=9999, host_header="x.example.com")) == ()


# ---------------------------------------------------------------------------------------
# Windows excluded ranges
# ---------------------------------------------------------------------------------------


def test_a_port_inside_an_excluded_range_is_not_free() -> None:
    registry = PortRegistry((), excluded_ranges=((8000, 8010),))

    assessment = registry.assess(8005)

    assert assessment.status is PortStatus.EXCLUDED
    assert assessment.status.blocks_binding is True
    assert assessment.excluded_range == (8000, 8010)


def test_an_excluded_range_blocks_a_binding_and_says_why() -> None:
    registry = PortRegistry((), excluded_ranges=((8000, 8010),))

    conflicts = registry.conflicts_for(BindingRequest(port=8005, host_header="x.example.com"))

    assert [conflict.kind for conflict in conflicts] == [ConflictKind.EXCLUDED_RANGE]
    assert conflicts[0].blocks_binding is True
    assert "8000-8010" in conflicts[0].detail


def test_a_port_windows_excludes_because_http_sys_holds_it_is_not_treated_as_reserved(
    registry: PortRegistry,
) -> None:
    # A real server lists 80 and 443 among its excluded ranges precisely because HTTP.sys has
    # them. Reading that as a Hyper-V reservation would refuse the most ordinary deployment there
    # is.
    assert (80, 80) in registry.excluded_ranges

    conflicts = registry.conflicts_for(BindingRequest(port=80, host_header="fresh.example.com"))

    assert ConflictKind.EXCLUDED_RANGE not in {conflict.kind for conflict in conflicts}


def test_a_proposed_port_never_lands_inside_an_excluded_range() -> None:
    registry = PortRegistry((), excluded_ranges=((8000, 8010),))

    assert registry.propose_port() == 8011


def test_excluded_ranges_are_repaired_rather_than_dropped() -> None:
    # A reservation reported backwards or partly outside the port space is still a reservation.
    reported = ((8010, 8000), (0, 5), (65000, 70000), (8010, 8000))
    registry = PortRegistry((), excluded_ranges=reported)

    assert registry.excluded_ranges == ((1, 5), (8000, 8010), (65000, 65535))


def test_a_registry_built_without_ranges_is_silent_about_hyper_v(snapshot) -> None:
    registry = build_port_registry(snapshot)

    assert registry.excluded_ranges == ()
    assert registry.assess(9999).status is PortStatus.FREE


# ---------------------------------------------------------------------------------------
# Proposing a port
# ---------------------------------------------------------------------------------------


def test_a_proposed_port_avoids_everything_the_snapshot_knows_about(
    registry: PortRegistry,
) -> None:
    port = registry.propose_port(start=3000, end=42000)

    assert registry.is_free(port) is True
    assert port not in PROXY_PORTS
    assert registry.claims_for(port) == ()


def test_a_preferred_port_is_kept_when_it_is_genuinely_free(registry: PortRegistry) -> None:
    assert registry.propose_port(preferred=9999) == 9999


def test_a_preferred_port_that_is_taken_is_replaced_silently(registry: PortRegistry) -> None:
    proposed = registry.propose_port(preferred=3000)

    assert proposed != 3000
    assert registry.is_free(proposed) is True


def test_a_reserved_port_is_not_proposed_even_though_it_blocks_nothing_today() -> None:
    registry = PortRegistry((url_acl(8000),))

    assert registry.propose_port() == 8001


def test_no_port_from_the_windows_dynamic_range_is_ever_proposed() -> None:
    registry = PortRegistry(())

    port = registry.propose_port(start=EPHEMERAL_PORT_FLOOR - 1, end=EPHEMERAL_PORT_FLOOR + 100)

    assert port == EPHEMERAL_PORT_FLOOR - 1


def test_an_exhausted_range_raises_rather_than_returning_a_sentinel() -> None:
    registry = PortRegistry((listener(8000), listener(8001)))

    with pytest.raises(errors.PlanError, match="8000 and 8001"):
        registry.propose_port(start=8000, end=8001)


def test_an_exhausted_ephemeral_only_range_raises() -> None:
    registry = PortRegistry(())

    with pytest.raises(errors.PlanError):
        registry.propose_port(start=EPHEMERAL_PORT_FLOOR, end=65535)


# ---------------------------------------------------------------------------------------
# Input validation and presentation
# ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("port", [0, -1, 65536])
def test_an_impossible_port_is_rejected_rather_than_reported_free(port: int) -> None:
    registry = PortRegistry(())

    with pytest.raises(ValueError):
        registry.assess(port)


def test_a_claim_out_of_range_is_kept_out_of_the_index() -> None:
    registry = PortRegistry((PortClaim(port=0, source=PortSource.IIS_BINDING, detail="net.tcp"),))

    assert registry.claimed_ports == ()


def test_an_assessment_summarises_its_own_evidence(registry: PortRegistry) -> None:
    summary = registry.assess(5357).summary

    assert "5357" in summary
    assert "reserved, nothing listening" in summary
    assert "HTTP.sys URL ACL" in summary


def test_a_conflict_labels_itself_with_the_site_and_its_state(registry: PortRegistry) -> None:
    conflicts = registry.conflicts_for(BindingRequest(port=80, host_header="api.alpha-example.com"))
    stopped = next(
        conflict for conflict in conflicts if conflict.site_state is RunState.STOPPED
    )

    assert "Alpha.ApiSite" in stopped.label
    assert "stopped" in stopped.label
