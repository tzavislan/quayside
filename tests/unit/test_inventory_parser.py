"""
The collector document reader: the refusal, the schema gate, and the shapes in between.

The fixture these run against is a sanitized capture of a real nine-site server, so the awkward
cases in it — a stopped site that duplicates a running one's binding, six proxy targets in no
binding table, a site whose state is Unknown, a recorded section failure — are situations that
actually occurred rather than ones an author thought of.

TAGS: unit-tests, inventory, parsing, elevation, json, partial-data, port-conflict
LINKS:
- src/quayside/core/inventory/parser.py — the module under test
- src/quayside/core/inventory/parsing/ — the section parsers it composes
- tests/fixtures/inventory/crowded_server.json — the capture most of these read
- docs/inventory-schema.md — the contract both sides are written against
"""

from __future__ import annotations

import json
from datetime import timezone
from pathlib import Path
from typing import Any

import pytest

from quayside.core import errors
from quayside.core.inventory import (
    FATAL_ERROR_SECTIONS,
    HttpSysUrl,
    parse_excluded_port_ranges,
    parse_http_sys_url,
    parse_inventory,
)
from quayside.core.models import (
    HostingPattern,
    ManagedPipelineMode,
    PortSource,
    RunState,
    ServiceManager,
    SslFlags,
)

FIXTURE = Path("tests/fixtures/inventory/crowded_server.json")

ELEVATED_COLLECTOR: dict[str, Any] = {
    "scriptVersion": "1.0.0",
    "elevated": True,
    "psVersion": "5.1.26100.2161",
    "psEdition": "Desktop",
    "hostName": "WIN-EXAMPLE01",
    "osVersion": "Microsoft Windows Server 2025 Standard 10.0.26100",
    "is64BitProcess": True,
}


@pytest.fixture(scope="module")
def fixture_text(repo_root: Path) -> str:
    return (repo_root / FIXTURE).read_text(encoding="utf-8")


@pytest.fixture
def document(fixture_text: str) -> dict[str, Any]:
    # Re-parsed per test so a test that mutates the document cannot reach the next one.
    return json.loads(fixture_text)


@pytest.fixture
def snapshot(document: dict[str, Any]):
    return parse_inventory(document, server_profile_id="crowded", transport="ssh")


def envelope(**sections: Any) -> dict[str, Any]:
    """A minimal elevated document, with whatever collection sections a test needs."""
    base: dict[str, Any] = {
        "schemaVersion": "1.0",
        "collectedAt": "2026-08-15T17:38:40Z",
        "collector": dict(ELEVATED_COLLECTOR),
        "errors": [],
    }
    base.update(sections)
    return base


def site_node(name: str, **overrides: Any) -> dict[str, Any]:
    """One iis.sites[] entry with every required key present."""
    node: dict[str, Any] = {
        "id": 1,
        "name": name,
        "state": "Started",
        "physicalPath": "C:\\inetpub\\wwwroot",
        "appPool": "DefaultAppPool",
        "bindings": [],
        "applications": [],
        "vdirs": [],
        "webConfig": {},
    }
    node.update(overrides)
    return node


# ---------------------------------------------------------------------------------------
# The refusal — the highest-consequence behaviour in the package
# ---------------------------------------------------------------------------------------


def test_an_unelevated_capture_is_refused_rather_than_parsed() -> None:
    refusal = {
        "schemaVersion": "1.0",
        "collectedAt": "2026-08-15T17:38:40Z",
        "collector": {**ELEVATED_COLLECTOR, "elevated": False},
        "errors": [
            {
                "section": "elevation",
                "message": "The collector must run in an elevated PowerShell session.",
            }
        ],
    }

    with pytest.raises(errors.InventoryRefusedError) as caught:
        parse_inventory(refusal)

    # The collector's own reason is quoted, because it names what could not be read.
    assert "elevated PowerShell session" in str(caught.value)


def test_the_refusal_is_an_inventory_error_so_a_broad_handler_still_catches_it() -> None:
    document = envelope(collector={**ELEVATED_COLLECTOR, "elevated": False})

    with pytest.raises(errors.InventoryError):
        parse_inventory(document)


def test_an_unelevated_capture_is_refused_even_when_it_carries_sections(
    document: dict[str, Any],
) -> None:
    # An empty snapshot is the one failure mode that makes every conflict check pass, so the
    # elevation flag decides on its own — no amount of accompanying data can talk it round.
    document["collector"]["elevated"] = False

    with pytest.raises(errors.InventoryRefusedError):
        parse_inventory(document)


def test_a_refusal_never_yields_an_empty_snapshot() -> None:
    document = envelope(
        collector={**ELEVATED_COLLECTOR, "elevated": False},
        iis={"sites": []},
        ports={"tcpListeners": []},
    )

    with pytest.raises(errors.InventoryRefusedError):
        parse_inventory(document)


# ---------------------------------------------------------------------------------------
# Schema version
# ---------------------------------------------------------------------------------------


def test_a_major_schema_mismatch_is_refused_by_name() -> None:
    with pytest.raises(errors.SchemaVersionError) as caught:
        parse_inventory(envelope(schemaVersion="2.0"))

    assert caught.value.found == "2.0"
    assert caught.value.supported == "1.0"


def test_a_minor_schema_bump_is_accepted() -> None:
    snapshot = parse_inventory(envelope(schemaVersion="1.7"))

    assert snapshot.sites == ()


@pytest.mark.parametrize("declared", ["", "banana", "v1.0", "0.9"])
def test_an_unreadable_schema_version_is_refused(declared: str) -> None:
    with pytest.raises(errors.SchemaVersionError):
        parse_inventory(envelope(schemaVersion=declared))


# ---------------------------------------------------------------------------------------
# Missing is tolerated, malformed is not
# ---------------------------------------------------------------------------------------


def test_a_document_with_no_collection_sections_parses_to_empty_defaults() -> None:
    snapshot = parse_inventory(envelope())

    assert snapshot.sites == ()
    assert snapshot.port_claims == ()
    assert snapshot.certificates == ()
    assert snapshot.node_processes == ()
    assert snapshot.system.hostname == "WIN-EXAMPLE01"


def test_a_missing_collection_time_is_refused() -> None:
    document = envelope()
    del document["collectedAt"]

    with pytest.raises(errors.InventoryError, match="collectedAt"):
        parse_inventory(document)


def test_a_section_of_the_wrong_type_names_the_path_it_was_found_at() -> None:
    document = envelope(iis={"sites": {"name": "one site as an object"}})

    with pytest.raises(errors.InventoryError, match=r"iis\.sites"):
        parse_inventory(document)


def test_a_list_entry_of_the_wrong_type_names_its_index() -> None:
    document = envelope(iis={"sites": ["not an object"]})

    with pytest.raises(errors.InventoryError, match=r"iis\.sites\[0\]"):
        parse_inventory(document)


def test_a_boolean_where_a_port_belongs_is_a_shape_error() -> None:
    document = envelope(ports={"tcpListeners": [{"port": True, "pid": 4}]})

    with pytest.raises(errors.InventoryError, match="whole number"):
        parse_inventory(document)


def test_a_document_that_is_not_an_object_at_all_is_refused() -> None:
    with pytest.raises(errors.InventoryError):
        parse_inventory([{"schemaVersion": "1.0"}])  # type: ignore[arg-type]


# ---------------------------------------------------------------------------------------
# Zero, one, and many — the single-element list is where this contract has broken before
# ---------------------------------------------------------------------------------------


def test_an_empty_list_parses_to_no_entries() -> None:
    snapshot = parse_inventory(envelope(iis={"sites": []}))

    assert snapshot.sites == ()


def test_a_single_element_list_parses_to_one_entry() -> None:
    snapshot = parse_inventory(envelope(iis={"sites": [site_node("Only")]}))

    assert [site.name for site in snapshot.sites] == ["Only"]


def test_a_many_element_list_parses_to_every_entry() -> None:
    nodes = [site_node("One"), site_node("Two"), site_node("Three")]

    snapshot = parse_inventory(envelope(iis={"sites": nodes}))

    assert [site.name for site in snapshot.sites] == ["One", "Two", "Three"]


def test_a_list_normalised_twice_on_the_server_is_unwrapped() -> None:
    # ConvertTo-Json applied to an already-normalised list yields [[a, b]], which makes every
    # per-item property read back as an array. That defect shipped once and made the port table
    # report a single listener.
    nested = [[site_node("One"), site_node("Two")]]

    snapshot = parse_inventory(envelope(iis={"sites": nested}))

    assert [site.name for site in snapshot.sites] == ["One", "Two"]


def test_a_null_list_is_read_as_absent_rather_than_malformed() -> None:
    snapshot = parse_inventory(envelope(iis={"sites": None}, ports={"urlAcls": None}))

    assert snapshot.sites == ()
    assert snapshot.port_claims == ()


def test_the_fixture_covers_zero_one_and_many_in_real_data(snapshot) -> None:
    assert snapshot.site("Default Web Site").bindings == ()
    assert len(snapshot.site("Alpha.ApiSite").bindings) == 1
    assert len(snapshot.site("alpha-example.com").bindings) == 4
    assert snapshot.node_processes[0].listening_ports == ()
    assert snapshot.node_processes[1].listening_ports == (3001,)
    assert len(snapshot.disks) == 1


# ---------------------------------------------------------------------------------------
# Provenance and recorded failures
# ---------------------------------------------------------------------------------------


def test_provenance_the_document_cannot_know_is_carried_in(snapshot) -> None:
    assert snapshot.server_profile_id == "crowded"
    assert snapshot.collector.transport == "ssh"
    assert snapshot.collector.is_elevated is True


def test_the_collection_time_is_normalised_to_utc(snapshot) -> None:
    assert snapshot.collected_at.tzinfo is not None
    assert snapshot.collected_at.astimezone(timezone.utc).hour == 17
    assert snapshot.collector.finished_at == snapshot.collected_at


def test_a_recorded_section_failure_travels_with_the_snapshot(snapshot) -> None:
    assert [error.stage for error in snapshot.errors] == ["node.pm2"]
    assert snapshot.is_partial is True
    # node.pm2 degrades gracefully: it hides a supervisor listing, not a port conflict.
    assert snapshot.fatal_errors == ()


def test_a_failure_that_would_hide_a_live_port_conflict_is_fatal() -> None:
    document = envelope(errors=[{"section": "ports.tcpListeners", "message": "netsh timed out"}])

    snapshot = parse_inventory(document)

    assert "ports.tcplisteners" in FATAL_ERROR_SECTIONS
    assert [error.fatal for error in snapshot.errors] == [True]


def test_powershell_7_is_recorded_as_a_fatal_provenance_failure() -> None:
    document = envelope(collector={**ELEVATED_COLLECTOR, "psEdition": "Core"})

    snapshot = parse_inventory(document)

    stages = [error.stage for error in snapshot.errors]
    assert "collector.psEdition" in stages
    assert snapshot.fatal_errors


def test_a_32_bit_collector_is_recorded_as_a_fatal_provenance_failure() -> None:
    document = envelope(collector={**ELEVATED_COLLECTOR, "is64BitProcess": False})

    snapshot = parse_inventory(document)

    stages = [error.stage for error in snapshot.errors]
    assert "collector.is64BitProcess" in stages
    assert snapshot.system.architecture == "x86"


# ---------------------------------------------------------------------------------------
# The crowded server, section by section
# ---------------------------------------------------------------------------------------


def test_every_site_is_parsed_including_the_stopped_and_unknown_ones(snapshot) -> None:
    states = {site.name: site.state for site in snapshot.sites}

    assert len(snapshot.sites) == 9
    assert states["Alpha.ApiSite"] is RunState.STOPPED
    assert states["Default Web Site"] is RunState.UNKNOWN
    assert states["AlphaApi"] is RunState.STARTED


def test_the_duplicate_binding_survives_parsing(snapshot) -> None:
    # Two sites both claim *:80:api.alpha-example.com. Starting the stopped one fails while the
    # other holds it, and a parser that deduplicated by binding string would erase the evidence.
    owners = [
        site.name
        for site, binding in snapshot.iter_bindings()
        if binding.binding_information == "*:80:api.alpha-example.com"
    ]

    assert sorted(owners) == ["Alpha.ApiSite", "AlphaApi"]


def test_an_ip_based_https_binding_with_a_host_header_keeps_its_flags(snapshot) -> None:
    binding = next(b for b in snapshot.site("GammaAPI").bindings if b.port == 443)

    assert binding.ssl_flags is SslFlags.IP_BASED
    assert binding.host_header == "api.gamma-example.com"
    assert binding.is_sni_secured is False


def test_an_sni_binding_is_read_as_sni(snapshot) -> None:
    binding = next(b for b in snapshot.site("AlphaApi").bindings if b.port == 443)

    assert binding.ssl_flags is SslFlags.SNI
    assert binding.is_sni_secured is True


def test_applications_keep_their_own_pool_and_virtual_directory(snapshot) -> None:
    site = snapshot.site("alpha-example.com")
    studio = site.application("/studio")

    assert studio is not None
    assert studio.app_pool_name == "DeltaPlatform"
    assert [vdir.physical_path for vdir in studio.virtual_directories] == [
        "C:\\DeltaPlatform\\web\\studio"
    ]
    assert "DeltaPlatform" in site.app_pool_names


def test_no_managed_code_is_kept_distinct_from_classic_dotnet(snapshot) -> None:
    assert snapshot.app_pool("AlphaApi-Pool").is_no_managed_code is True
    assert snapshot.app_pool("DefaultAppPool").is_no_managed_code is False
    assert snapshot.app_pool("Classic .NET AppPool").pipeline_mode is ManagedPipelineMode.CLASSIC


def test_an_absent_managed_runtime_version_means_classic_not_no_managed_code() -> None:
    # IIS omits an attribute holding its default value, so absent is v4.0 while present-and-empty
    # is No Managed Code. Collapsing the two mislabels every Node pool on the server.
    document = envelope(iis={"appPools": [{"name": "Silent", "state": "Started"}]})

    snapshot = parse_inventory(document)

    assert snapshot.app_pool("Silent").managed_runtime_version == "v4.0"
    assert snapshot.app_pool("Silent").is_no_managed_code is False


def test_a_global_modules_file_version_is_carried_onto_the_model() -> None:
    # applicationHost.config records a name and an image path and no version, so the collector
    # reads the version resource off the DLL. Without it the module-httpplatform check compares
    # against an empty string forever and its "older than 1.2" warning cannot fire on any server.
    document = envelope(
        iis={
            "globalModules": [
                {"name": "httpPlatformHandler", "image": "C:\\x\\hph.dll", "version": "1.2.1073.0"}
            ]
        }
    )

    snapshot = parse_inventory(document)

    assert snapshot.global_modules[0].version == "1.2.1073.0"


def test_a_module_whose_image_could_not_be_read_reports_no_version() -> None:
    # Absent means "not determined", never "old" — the check must skip its comparison, not treat
    # the empty string as a low number.
    document = envelope(iis={"globalModules": [{"name": "RewriteModule", "image": ""}]})

    assert parse_inventory(document).global_modules[0].version == ""


def test_the_change_token_moves_only_when_the_server_does(snapshot, fixture_text: str) -> None:
    # Re-parsing the same capture is a second read of an unchanged server; the token has to match
    # or every plan would be discarded. Restating a site's state is a change and must not.
    reparsed = parse_inventory(json.loads(fixture_text), server_profile_id="crowded")
    stopped = next(site for site in snapshot.sites if site.state is RunState.STOPPED)

    assert snapshot.change_token == reparsed.change_token
    assert snapshot.change_token != _with_site_started(snapshot, stopped.name).change_token


def _with_site_started(snapshot, name: str):
    """The same snapshot with one stopped site started, which reclaims its bindings."""
    from dataclasses import replace

    sites = tuple(
        replace(site, state=RunState.STARTED) if site.name == name else site
        for site in snapshot.sites
    )
    return replace(snapshot, sites=sites)


def test_the_certificate_store_and_the_http_sys_bindings_line_up(snapshot) -> None:
    catch_all = next(b for b in snapshot.ssl_bindings if b.ip_port == "0.0.0.0:8172")
    sni = next(b for b in snapshot.ssl_bindings if b.host_name == "beta-example.com")

    assert catch_all.is_catch_all is True
    assert sni.uses_sni is True
    assert snapshot.certificate(sni.certificate_thumbprint) is not None


def test_node_installations_without_a_path_are_dropped(snapshot) -> None:
    # An MSI product code with no install location cannot be pinned in a web.config.
    assert snapshot.node_runtime.installations == (("C:\\Program Files\\nodejs\\", "22.20.0"),)
    assert snapshot.node_runtime.nvm_present is False
    assert snapshot.node_runtime.satisfies_major(20) is True


def test_a_paused_service_is_read_as_stopped(snapshot) -> None:
    # Paused is not serving, but it has not released what it was configured to hold either.
    paused = next(service for service in snapshot.node_services if service.name == "AlphaWebsite")

    assert paused.state is RunState.STOPPED
    assert paused.manager is ServiceManager.NSSM


def test_the_system_facts_are_split_out_of_the_collector_block(snapshot) -> None:
    assert snapshot.system.hostname == "WIN-EXAMPLE01"
    assert snapshot.system.os_version == "10.0.26100"
    assert snapshot.system.architecture == "x64"
    assert snapshot.system.iis_version == "Version 10.0"


# ---------------------------------------------------------------------------------------
# Port claims — the union, with provenance intact
# ---------------------------------------------------------------------------------------


def test_every_port_source_is_represented_and_none_are_collapsed(snapshot) -> None:
    sources = {claim.source for claim in snapshot.port_claims}

    assert sources == set(PortSource)
    assert len(snapshot.port_claims) == 120


def test_a_stopped_site_still_produces_a_binding_claim(snapshot) -> None:
    stopped = [
        claim
        for claim in snapshot.claims_for_port(80)
        if claim.source is PortSource.IIS_BINDING and claim.owner == "Alpha.ApiSite"
    ]

    assert stopped
    assert stopped[0].owner_state is RunState.STOPPED
    assert stopped[0].is_live_conflict is False
    assert stopped[0].is_stale_reservation is True


def test_every_proxy_target_becomes_a_claim_on_a_port_no_table_mentions(snapshot) -> None:
    proxied = {
        claim.port for claim in snapshot.port_claims if claim.detail.startswith("proxy-target:")
    }
    binding_ports = {binding.port for _, binding in snapshot.iter_bindings()}

    assert proxied == {3000, 3001, 5000, 5050, 5100, 41236}
    assert proxied.isdisjoint(binding_ports)


def test_a_url_acl_is_recorded_with_an_unknown_owner_state(snapshot) -> None:
    acl = next(
        claim
        for claim in snapshot.claims_for_port(5357)
        if claim.source is PortSource.URL_ACL
    )

    assert acl.owner_state is RunState.UNKNOWN
    assert acl.is_live_conflict is False


def test_http_sys_is_named_where_it_really_is_http_sys(snapshot) -> None:
    # Everything HTTP.sys fronts shows up as PID 4 in the socket table, which would otherwise read
    # as a stray service squatting on the port IIS needs.
    listeners = [
        claim
        for claim in snapshot.claims_for_port(80)
        if claim.source is PortSource.TCP_LISTENER
    ]

    assert [claim.owner for claim in listeners] == ["HTTP.sys"]


def test_pid_4_is_not_called_http_sys_on_a_port_it_only_shares(snapshot) -> None:
    # PID 4 also owns SMB on 445 and NetBIOS on 139, which have nothing to do with HTTP.sys.
    smb = next(claim for claim in snapshot.claims_for_port(445))

    assert smb.owner == "System"


def test_binding_claims_are_rebuilt_from_the_sites_when_the_port_table_failed(
    document: dict[str, Any],
) -> None:
    # Losing ports.iisBindingPorts must not report a server with no IIS ports in use — that is
    # the false negative this whole module exists to prevent.
    del document["ports"]["iisBindingPorts"]

    snapshot = parse_inventory(document)

    rebuilt = [
        claim
        for claim in snapshot.claims_for_port(80)
        if claim.source is PortSource.IIS_BINDING and claim.owner == "Alpha.ApiSite"
    ]
    assert rebuilt
    assert rebuilt[0].owner_state is RunState.STOPPED


# ---------------------------------------------------------------------------------------
# HTTP.sys URL prefixes and excluded ranges
# ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("HTTP://+:5985/WSMAN/", ("http", "+", 5985, "/WSMAN/")),
        ("https://*:8172/", ("https", "*", 8172, "/")),
        ("http://127.0.0.1/", ("http", "127.0.0.1", 80, "/")),
        ("https://example.com/", ("https", "example.com", 443, "/")),
        ("HTTPS://[::1]:8443/api/", ("https", "[::1]", 8443, "/api/")),
    ],
)
def test_an_http_sys_prefix_is_split_into_the_parts_the_union_needs(
    url: str, expected: tuple[str, str, int, str]
) -> None:
    # urllib is not used here: `+` and `*` are legal hosts in an HTTP.sys prefix and a standard
    # URL parser drops them, which would drop the port claim with them.
    parsed = parse_http_sys_url(url)

    assert isinstance(parsed, HttpSysUrl)
    assert (parsed.scheme, parsed.host, parsed.port, parsed.path) == expected


@pytest.mark.parametrize("url", ["", "not a url", "ftp://example.com/", "://5985/"])
def test_an_unreadable_prefix_yields_no_claim_rather_than_a_guess(url: str) -> None:
    assert parse_http_sys_url(url) is None


def test_excluded_port_ranges_are_read_from_the_raw_document(document: dict[str, Any]) -> None:
    expected = ((80, 80), (443, 443), (5985, 5985), (47001, 47001))

    assert parse_excluded_port_ranges(document) == expected


def test_an_excluded_range_with_no_end_is_read_as_a_single_port() -> None:
    document = envelope(ports={"excludedPortRanges": [{"start": 50000}]})

    assert parse_excluded_port_ranges(document) == ((50000, 50000),)


def test_a_document_with_no_excluded_ranges_yields_none() -> None:
    assert parse_excluded_port_ranges(envelope()) == ()


def test_the_hosting_pattern_of_every_fixture_site_is_classified(snapshot) -> None:
    patterns = {site.name: site.hosting_pattern for site in snapshot.sites}

    assert patterns["GammaWeb"] is HostingPattern.ARR_PROXY
    assert patterns["alpha-example.com"] is HostingPattern.STATIC_MANAGED
    assert sum(1 for p in patterns.values() if p is HostingPattern.ARR_PROXY) == 6
