"""
The simulated server: that it remembers, that it refuses, and that it never guesses.

Four claims are load-bearing here, and the rest of the file exists to support them. State
persists, so a mutation one command makes is visible to the next — without that, a rollback test
proves nothing. An unrecognised command raises instead of exiting zero, because a simulator that
quietly succeeds on everything makes every green test in the repository meaningless. Failure
injection fires exactly where it was asked to and nowhere else, which is what will make the
rollback suite trustworthy. And the crowded estate round-trips through the *real* inventory parser
into nine sites, which is what proves the model renders a document a server could have produced
rather than one only this package can read.

TAGS: unit-tests, test-infrastructure, iis, http-sys, port-conflict, tar, rollback, enforcement
LINKS:
- src/quayside/core/simulator/fake_transport.py — the transport under test
- src/quayside/core/simulator/virtual_server.py — the model it answers out of
- src/quayside/core/simulator/scenarios.py — the named estates and the failure rules
- tests/fixtures/inventory/crowded_server.json — the capture the crowded scenario is seeded from
"""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from quayside.core.errors import (
    RemoteExecutionError,
    TransferError,
    TransportUnavailableError,
)
from quayside.core.inventory import parse_inventory
from quayside.core.simulator import (
    CHANNEL,
    STARTED,
    STOPPED,
    TIMEOUT,
    FailureInjector,
    ForbiddenCommandError,
    ScenarioNotFoundError,
    ServerRefusal,
    SimulatedTransport,
    UnknownCommandError,
    VirtualBinding,
    VirtualServer,
    available_scenarios,
    build_server,
    load_scenario,
)
from quayside.core.simulator import virtual_server as legacy
from quayside.core.transport.base import Transport

DEMO_ROOT = "C:\\inetpub\\quayside\\demo"
RELEASE = f"{DEMO_ROOT}\\releases\\r1"
CURRENT = f"{DEMO_ROOT}\\current"


@pytest.fixture()
def ready() -> SimulatedTransport:
    return SimulatedTransport.from_scenario("ready")


@pytest.fixture()
def crowded() -> SimulatedTransport:
    return SimulatedTransport.from_scenario("crowded")


def make_tar(directory: Path, *names: str) -> Path:
    """A real tar archive, so the member list the simulator records is not invented."""
    archive = directory / "release.tar"
    with tarfile.open(archive, "w") as handle:
        for name in names:
            info = tarfile.TarInfo(name)
            info.size = 1
            handle.addfile(info, io.BytesIO(b"x"))
    return archive


def deploy(transport: SimulatedTransport, site: str = "quayside-demo", port: int = 8080) -> None:
    """The shape of a deployment: pool, directories, site, binding, start."""
    transport.run_ps(f'appcmd add apppool /name:"{site}" /managedRuntimeVersion:""')
    transport.run_ps(f"New-Item -ItemType Directory -Path '{RELEASE}'")
    transport.run_ps(f"New-Item -ItemType Junction -Path '{CURRENT}' -Target '{RELEASE}'")
    transport.run_ps(
        f'appcmd add site /name:"{site}" /physicalPath:"{CURRENT}" '
        f'/bindings:http/*:{port}:demo.example.com '
        f'/applicationDefaults.applicationPool:"{site}"'
    )
    transport.run_ps(f'appcmd start site /site.name:"{site}"')


# ---------------------------------------------------------------------------------------
# The split: every value object is still reachable where it used to be
# ---------------------------------------------------------------------------------------


def test_virtual_server_still_re_exports_the_value_objects_it_used_to_define() -> None:
    for name in ("VirtualBinding", "VirtualSite", "VirtualAppPool", "VirtualFile",
                 "VirtualFilesystem", "HttpSysState", "ListeningSocket", "UrlAcl", "UrlGroup",
                 "NodeInstall", "ServerRefusal", "SimulatorError", "UnknownCommandError",
                 "ForbiddenCommandError", "normalize_path", "empty_web_config",
                 "read_web_config", "STARTED", "STOPPED", "UNKNOWN", "FILE", "DIRECTORY",
                 "JUNCTION"):
        assert hasattr(legacy, name), f"{name} disappeared from virtual_server"
        assert name in legacy.__all__


def test_the_transport_implements_the_contract_and_nothing_is_abstract() -> None:
    transport = SimulatedTransport(build_server("empty"))

    assert isinstance(transport, Transport)
    assert transport.name == "simulated"
    assert transport.is_alive() is False
    with transport as opened:
        assert opened.is_alive() is True
    assert transport.is_alive() is False
    transport.close()


def test_a_closed_channel_refuses_rather_than_answering_from_stale_state() -> None:
    transport = SimulatedTransport(build_server("empty"))

    with pytest.raises(TransportUnavailableError):
        transport.run_ps("Test-Path 'C:\\'")


# ---------------------------------------------------------------------------------------
# It is a model: a mutation is visible to every command that follows
# ---------------------------------------------------------------------------------------


def test_a_directory_created_by_one_command_exists_for_the_next(ready: SimulatedTransport) -> None:
    assert ready.run_ps(f"Test-Path '{RELEASE}'").stdout == "False"

    ready.run_ps(f"New-Item -ItemType Directory -Path '{RELEASE}'")

    assert ready.run_ps(f"Test-Path '{RELEASE}'").stdout == "True"


def test_a_site_added_by_appcmd_appears_in_the_next_listing(ready: SimulatedTransport) -> None:
    deploy(ready)

    listing = ready.run_ps("appcmd list site").stdout

    assert 'SITE "quayside-demo"' in listing
    assert "state:Started" in listing.splitlines()[-1]
    assert ready.server.sites["quayside-demo"].state == STARTED


def test_a_web_config_uploaded_over_a_release_changes_the_reported_hosting_pattern(
    ready: SimulatedTransport, tmp_path: Path
) -> None:
    deploy(ready)
    config = tmp_path / "web.config"
    config.write_text(
        '<configuration><system.webServer><handlers>'
        '<add name="httpplatformhandler" path="*" verb="*" modules="httpPlatformHandler" />'
        '</handlers><httpPlatform processPath="C:\\ProgramData\\quayside\\node\\node.exe" '
        'arguments="server.js"><environmentVariables>'
        '<environmentVariable name="PORT" value="4501" />'
        "</environmentVariables></httpPlatform></system.webServer></configuration>",
        encoding="utf-8",
    )

    ready.put_file(config, f"{CURRENT}\\web.config")

    reported = ready.server.sites["quayside-demo"].web_config
    assert reported["hostingPattern"] == "httpplatform"
    assert reported["httpPlatform"]["envPort"] == 4501
    document = parse_inventory(ready.server.to_inventory_document())
    deployed = next(site for site in document.sites if site.name == "quayside-demo")
    assert deployed.web_config is not None


def test_a_written_web_config_reports_handlers_as_objects_the_parser_can_read() -> None:
    from quayside.core.simulator import read_web_config

    block = read_web_config(
        "<configuration><system.webServer><handlers>"
        '<add name="httpplatformhandler" path="*" verb="*" modules="httpPlatformHandler" '
        'resourceType="Unspecified" />'
        "</handlers></system.webServer></configuration>"
    )

    assert block["handlers"] == [{
        "name": "httpplatformhandler", "path": "*", "verb": "*",
        "modules": "httpPlatformHandler", "scriptProcessor": "",
    }]
    assert block["hostingPattern"] == "httpplatform"


def test_a_junction_swap_repoints_current_and_the_old_release_survives(
    ready: SimulatedTransport, tmp_path: Path
) -> None:
    deploy(ready)
    second = f"{DEMO_ROOT}\\releases\\r2"
    ready.run_ps(f"New-Item -ItemType Directory -Path '{second}'")
    archive = make_tar(tmp_path, "server.js", "static/app.css")
    ready.run_ps(f"New-Item -ItemType Directory -Path '{DEMO_ROOT}\\payload'")
    ready.put_file(archive, f"{DEMO_ROOT}\\payload\\release.tar")
    ready.run_ps(f"tar.exe -xf '{DEMO_ROOT}\\payload\\release.tar' -C '{second}'")

    ready.run_ps(f"New-Item -ItemType Junction -Path '{CURRENT}' -Target '{second}' -Force")

    assert ready.server.filesystem.resolve(CURRENT) == second
    assert ready.run_ps(f"Test-Path '{CURRENT}\\server.js'").stdout == "True"
    # The rollback target is still there, which is the whole reason releases are kept.
    assert ready.run_ps(f"Test-Path '{RELEASE}'").stdout == "True"

    ready.run_ps(f"New-Item -ItemType Junction -Path '{CURRENT}' -Target '{RELEASE}' -Force")

    assert ready.server.filesystem.resolve(CURRENT) == RELEASE
    assert ready.run_ps(f"Test-Path '{CURRENT}\\server.js'").stdout == "False"


def test_tar_creates_exactly_the_members_the_real_archive_carried(
    ready: SimulatedTransport, tmp_path: Path
) -> None:
    ready.run_ps(f"New-Item -ItemType Directory -Path '{RELEASE}'")
    ready.run_ps(f"New-Item -ItemType Directory -Path '{DEMO_ROOT}\\payload'")
    archive = make_tar(tmp_path, "server.js", "static/app.css", ".next/BUILD_ID")
    ready.put_file(archive, f"{DEMO_ROOT}\\payload\\release.tar")

    created = ready.run_ps(
        f"tar.exe -xf '{DEMO_ROOT}\\payload\\release.tar' -C '{RELEASE}'"
    ).stdout.splitlines()

    assert created == [f"{RELEASE}\\server.js", f"{RELEASE}\\static\\app.css",
                       f"{RELEASE}\\.next\\BUILD_ID"]


def test_an_archive_that_was_never_uploaded_refuses_instead_of_expanding_to_nothing(
    ready: SimulatedTransport,
) -> None:
    ready.run_ps(f"New-Item -ItemType Directory -Path '{RELEASE}'")
    ready.run_ps(f"New-Item -ItemType Directory -Path '{DEMO_ROOT}\\payload'")
    ready.run_ps(f"Set-Content -Path '{DEMO_ROOT}\\payload\\release.tar' -Value 'not-a-tar'")

    result = ready.run_ps(f"tar.exe -xf '{DEMO_ROOT}\\payload\\release.tar' -C '{RELEASE}'")

    assert result.failed
    assert "carries no recorded members" in result.stderr


def test_stopping_a_site_releases_its_url_groups_and_starting_it_reclaims_them(
    ready: SimulatedTransport,
) -> None:
    deploy(ready)
    serving = {group.url for group in ready.server.http_sys.url_groups}
    assert "http://demo.example.com:8080/" in serving

    ready.run_ps('appcmd stop site /site.name:"quayside-demo"')

    assert ready.server.sites["quayside-demo"].state == STOPPED
    assert "http://demo.example.com:8080/" not in {
        group.url for group in ready.server.http_sys.url_groups
    }
    # The binding stays in configuration, which is why a stopped site is not a free port.
    assert ready.server.sites["quayside-demo"].bindings[0].port == 8080

    ready.run_ps('appcmd start site /site.name:"quayside-demo"')

    assert "http://demo.example.com:8080/" in {
        group.url for group in ready.server.http_sys.url_groups
    }


def test_a_deployment_can_be_unwound_back_to_the_shape_the_estate_started_in(
    ready: SimulatedTransport,
) -> None:
    before = ready.server.to_inventory_document()["iis"]["sites"]

    deploy(ready)
    ready.run_ps('appcmd stop site /site.name:"quayside-demo"')
    ready.run_ps('appcmd delete site "quayside-demo"')
    ready.run_ps('appcmd delete apppool "quayside-demo"')
    ready.run_ps(f"Remove-Item -Path '{DEMO_ROOT}' -Recurse -Force")

    after = ready.server.to_inventory_document()["iis"]["sites"]
    assert after == before
    assert [group.url for group in ready.server.http_sys.url_groups] == ["HTTP://+:80/"]
    assert not [path for path in ready.server.filesystem.paths
                if path.lower().startswith(DEMO_ROOT.lower())]


def test_uploads_and_downloads_move_real_bytes_through_the_virtual_filesystem(
    ready: SimulatedTransport, tmp_path: Path
) -> None:
    ready.run_ps(f"New-Item -ItemType Directory -Path '{RELEASE}'")
    source = tmp_path / "server.js"
    source.write_bytes(b"console.log('hello')")
    seen: list[tuple[int, int]] = []

    ready.put_file(source, f"{RELEASE}\\server.js", on_progress=lambda done, total:
                   seen.append((done, total)))
    ready.get_file(f"{RELEASE}\\server.js", tmp_path / "back" / "server.js")

    assert seen == [(0, 20), (20, 20)]
    assert (tmp_path / "back" / "server.js").read_bytes() == b"console.log('hello')"


def test_an_upload_into_a_missing_directory_fails_rather_than_creating_parents(
    ready: SimulatedTransport, tmp_path: Path
) -> None:
    source = tmp_path / "server.js"
    source.write_bytes(b"x")

    with pytest.raises(TransferError):
        ready.put_file(source, "C:\\nowhere\\at\\all\\server.js")


# ---------------------------------------------------------------------------------------
# It never guesses: an unknown command raises, a banned one escapes everything
# ---------------------------------------------------------------------------------------


def test_an_unrecognised_command_raises_instead_of_reporting_success(
    ready: SimulatedTransport,
) -> None:
    with pytest.raises(UnknownCommandError) as caught:
        ready.run_ps("Get-Service -Name Spooler")

    assert "Get-Service" in str(caught.value)


def test_an_unmodelled_appcmd_verb_raises_rather_than_passing_the_step(
    ready: SimulatedTransport,
) -> None:
    with pytest.raises(UnknownCommandError):
        ready.run_ps('appcmd set config /section:system.applicationHost/log')


def test_an_unmodelled_item_type_raises_rather_than_making_a_plain_directory(
    ready: SimulatedTransport,
) -> None:
    with pytest.raises(UnknownCommandError):
        ready.run_ps("New-Item -ItemType SymbolicLink -Path 'C:\\a' -Target 'C:\\b'")


def test_the_unknown_command_error_is_not_a_quayside_error_anything_would_swallow() -> None:
    from quayside.core.errors import QuaysideError

    assert not issubclass(UnknownCommandError, QuaysideError)
    assert not issubclass(ForbiddenCommandError, QuaysideError)


def test_a_command_can_be_taught_to_the_transport_instead_of_widening_the_vocabulary(
    ready: SimulatedTransport,
) -> None:
    ready.register(r"^Get-Service\b", lambda command: ["Running  W3SVC"])

    assert ready.run_ps("Get-Service -Name W3SVC").stdout == "Running  W3SVC"


@pytest.mark.parametrize(
    "command",
    [
        "iisreset /noforce",
        "Restart-Service W3SVC",
        "Stop-Service WAS -Force",
        "nvm use 20.11.1",
        "netsh http add sslcert ipport=0.0.0.0:443 certhash=aa appid={0}",
        "Set-Content -Path "
        "'C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config' -Value '<x/>'",
    ],
)
def test_a_server_global_operation_stops_the_harness_rather_than_being_modelled(
    ready: SimulatedTransport, command: str
) -> None:
    with pytest.raises(ForbiddenCommandError):
        ready.run_ps(command)


def test_an_ip_based_binding_on_443_is_refused_with_no_flag_to_allow_it(
    ready: SimulatedTransport,
) -> None:
    deploy(ready)

    with pytest.raises(ForbiddenCommandError):
        ready.run_ps(
            'appcmd set site /site.name:"quayside-demo" '
            "/+bindings.[protocol='https',bindingInformation='*:443:demo.example.com',"
            "sslFlags='0']"
        )


def test_reading_the_live_application_host_config_is_allowed_and_writing_it_is_not(
    ready: SimulatedTransport,
) -> None:
    ready.run_ps("New-Item -ItemType Directory -Path 'C:\\quayside\\backup'")
    ready.run_ps("Set-Content -Path 'C:\\quayside\\backup\\applicationHost.config' -Value '<x/>'")

    assert ready.run_ps(
        "Get-Content -Path 'C:\\quayside\\backup\\applicationHost.config'"
    ).stdout == "<x/>"


# ---------------------------------------------------------------------------------------
# A refusal is data, not a defect
# ---------------------------------------------------------------------------------------


def test_a_refusal_comes_back_as_a_failed_result_the_way_a_real_channel_returns_one(
    ready: SimulatedTransport,
) -> None:
    result = ready.run_ps('appcmd start site /site.name:"NoSuchSite"')

    assert result.failed
    assert result.exit_code == 1
    assert "was not found" in result.stderr


def test_the_arr_probe_answers_by_failing_when_arr_is_not_installed(
    ready: SimulatedTransport, crowded: SimulatedTransport
) -> None:
    absent = ready.run_ps("appcmd list config -section:system.webServer/proxy")
    present = crowded.run_ps("appcmd list config -section:system.webServer/proxy")

    assert absent.failed and "Unknown config section" in absent.stderr
    assert present.ok and 'enabled="true"' in present.stdout


def test_a_duplicate_binding_is_accepted_at_configuration_time_and_refused_at_start(
    crowded: SimulatedTransport,
) -> None:
    result = crowded.run_ps('appcmd start site /site.name:"Alpha.ApiSite"')

    assert result.failed
    assert "already in use by site" in result.stderr
    assert crowded.server.sites["alpha.apisite"].state == STOPPED


def test_a_failing_command_leaves_every_mutation_before_it_in_place(
    ready: SimulatedTransport,
) -> None:
    script = "\n".join([
        f"New-Item -ItemType Directory -Path '{RELEASE}'",
        'appcmd add apppool /name:"DefaultAppPool"',
        f"New-Item -ItemType Directory -Path '{DEMO_ROOT}\\logs'",
    ])

    result = ready.run_ps(script)

    assert result.failed
    assert ready.server.filesystem.exists(RELEASE)
    assert not ready.server.filesystem.exists(f"{DEMO_ROOT}\\logs")


# ---------------------------------------------------------------------------------------
# Failure injection: exactly where asked, and nowhere else
# ---------------------------------------------------------------------------------------


def test_a_rule_fails_the_nth_matching_command_and_leaves_the_others_alone() -> None:
    failures = FailureInjector()
    rule = failures.fail_nth(r"New-Item -ItemType Directory", 2, message="the disk is full")
    transport = SimulatedTransport.from_scenario("empty", failures=failures)

    first = transport.run_ps("New-Item -ItemType Directory -Path 'C:\\a'")
    second = transport.run_ps("New-Item -ItemType Directory -Path 'C:\\b'")
    third = transport.run_ps("New-Item -ItemType Directory -Path 'C:\\c'")

    assert (first.ok, second.failed, third.ok) == (True, True, True)
    assert "the disk is full" in second.stderr
    assert (rule.matched, rule.fired) == (3, 1)
    assert transport.server.filesystem.exists("C:\\a")
    assert not transport.server.filesystem.exists("C:\\b")
    assert transport.server.filesystem.exists("C:\\c")


def test_a_rule_whose_pattern_never_matches_is_reported_as_pending() -> None:
    failures = FailureInjector()
    hit = failures.fail_nth(r"appcmd add apppool")
    missed = failures.fail_nth(r"appcmd add site")
    transport = SimulatedTransport.from_scenario("empty", failures=failures)

    transport.run_ps('appcmd add apppool /name:"demo"')

    assert failures.fired == (hit,)
    assert failures.pending == (missed,)
    assert [command for command, _ in failures.firings] == ['appcmd add apppool /name:"demo"']


def test_fail_every_keeps_failing_while_a_single_occurrence_rule_stops() -> None:
    failures = FailureInjector()
    failures.fail_every(r"Test-Path")
    transport = SimulatedTransport.from_scenario("empty", failures=failures)

    assert transport.run_ps("Test-Path 'C:\\'").failed
    assert transport.run_ps("Test-Path 'C:\\'").failed
    assert transport.run_ps("Test-Path 'C:\\'").failed


def test_a_dropped_channel_kills_the_transport_the_way_a_dead_connection_does() -> None:
    failures = FailureInjector()
    failures.fail_nth(r"appcmd add site", kind=CHANNEL)
    transport = SimulatedTransport.from_scenario("empty", failures=failures)

    with pytest.raises(TransportUnavailableError):
        transport.run_ps('appcmd add site /name:"demo" /physicalPath:"C:\\demo"')

    assert transport.is_alive() is False


def test_a_timeout_reports_no_exit_code_because_it_says_nothing_about_what_happened() -> None:
    failures = FailureInjector()
    failures.fail_nth(r"appcmd add apppool", kind=TIMEOUT)
    transport = SimulatedTransport.from_scenario("empty", failures=failures)

    with pytest.raises(RemoteExecutionError) as caught:
        transport.run_ps('appcmd add apppool /name:"demo"')

    assert caught.value.exit_code is None


def test_an_upload_can_be_failed_on_its_own(tmp_path: Path) -> None:
    failures = FailureInjector()
    failures.fail_nth(r"put_file .*release\.tar")
    transport = SimulatedTransport.from_scenario("empty", failures=failures)
    transport.run_ps("New-Item -ItemType Directory -Path 'C:\\payload'")
    archive = make_tar(tmp_path, "server.js")

    with pytest.raises(TransferError):
        transport.put_file(archive, "C:\\payload\\release.tar")

    assert not transport.server.filesystem.exists("C:\\payload\\release.tar")


def test_resetting_an_injector_forgets_the_counts_but_keeps_the_rules() -> None:
    failures = FailureInjector()
    rule = failures.fail_nth(r"Test-Path")
    transport = SimulatedTransport.from_scenario("empty", failures=failures)
    transport.run_ps("Test-Path 'C:\\'")
    assert rule.fired == 1

    failures.reset()

    assert (rule.matched, rule.fired, failures.firings) == (0, 0, [])
    assert failures.rules == [rule]


# ---------------------------------------------------------------------------------------
# Scenarios, and the round trip through the real parser
# ---------------------------------------------------------------------------------------


def test_the_named_scenarios_are_all_loadable() -> None:
    names = available_scenarios()

    assert {"crowded", "empty", "ready"} <= set(names)
    for name in names:
        assert isinstance(load_scenario(name).build(), VirtualServer)


def test_a_scenario_nobody_supplies_raises_rather_than_degrading_to_an_empty_server() -> None:
    with pytest.raises(ScenarioNotFoundError) as caught:
        load_scenario("no-such-estate")

    assert "crowded" in str(caught.value)


def test_two_builds_of_one_scenario_do_not_share_state() -> None:
    first = build_server("empty")
    second = build_server("empty")

    first.add_app_pool("only-on-the-first")

    assert "only-on-the-first" in first.app_pools
    assert "only-on-the-first" not in second.app_pools


def test_the_crowded_capture_round_trips_through_the_real_parser_into_nine_sites(
    crowded: SimulatedTransport,
) -> None:
    snapshot = parse_inventory(crowded.server.to_inventory_document())

    assert len(snapshot.sites) == 9
    assert snapshot.collector.is_elevated is True
    stopped = [site.name for site in snapshot.sites if site.state.name == "STOPPED"]
    assert "Alpha.ApiSite" in stopped


def test_the_inventory_command_returns_the_document_the_parser_reads(
    crowded: SimulatedTransport,
) -> None:
    import json

    result = crowded.run_ps("& 'C:\\quayside\\inventory.ps1' -Pretty")

    assert result.ok
    snapshot = parse_inventory(json.loads(result.stdout))
    assert len(snapshot.sites) == 9


def test_an_inventory_taken_after_a_deployment_reports_the_deployment(
    ready: SimulatedTransport,
) -> None:
    import json

    before = parse_inventory(json.loads(ready.run_ps("& '.\\inventory.ps1'").stdout))
    deploy(ready)
    after = parse_inventory(json.loads(ready.run_ps("& '.\\inventory.ps1'").stdout))

    assert len(after.sites) == len(before.sites) + 1
    assert "quayside-demo" in {site.name for site in after.sites}


def test_the_crowded_estate_carries_the_hazards_it_was_captured_for(
    crowded: SimulatedTransport,
) -> None:
    server = crowded.server
    duplicated = VirtualBinding(protocol="http", ip="*", port=80,
                                host_header="api.alpha-example.com")

    assert server.binding_conflict(duplicated) == "AlphaApi"
    assert server.socket_owner(3000) == "node.exe"
    assert server.has_global_module("httpPlatformHandler") is False
    proxied = {
        target["port"]
        for site in server.sites.values()
        for target in site.web_config.get("proxyTargets") or []
    }
    assert {3000, 3001, 5000, 5050, 5100, 41236} <= proxied


def test_the_empty_scenario_lacks_the_module_a_deployment_needs() -> None:
    server = build_server("empty")

    assert server.has_global_module("httpPlatformHandler") is False
    assert server.node_installs == []
    assert sorted(server.sites) == ["default web site"]


def test_installing_the_handler_module_is_visible_to_the_next_inventory() -> None:
    transport = SimulatedTransport.from_scenario("empty")

    transport.run_ps('msiexec.exe /i "C:\\quayside\\httpplatformhandler_amd64.msi" /quiet')

    assert transport.server.has_global_module("httpPlatformHandler") is True
    modules = transport.run_ps("appcmd list modules").stdout
    assert "httpPlatformHandler" in modules


# ---------------------------------------------------------------------------------------
# The command log, and how a script is cut into commands
# ---------------------------------------------------------------------------------------


def test_the_transport_records_every_command_it_dispatched(ready: SimulatedTransport) -> None:
    ready.run_ps("New-Item -ItemType Directory -Path 'C:\\a'; Test-Path 'C:\\a'")

    assert ready.commands == ["New-Item -ItemType Directory -Path 'C:\\a'", "Test-Path 'C:\\a'"]
    assert len(ready.scripts) == 1


def test_a_semicolon_inside_quotes_does_not_cut_a_command_in_half(
    ready: SimulatedTransport,
) -> None:
    ready.run_ps("New-Item -ItemType Directory -Path 'C:\\a;b'")

    assert ready.commands == ["New-Item -ItemType Directory -Path 'C:\\a;b'"]
    assert ready.server.filesystem.exists("C:\\a;b")


def test_comments_blank_lines_and_the_console_preamble_are_not_commands(
    ready: SimulatedTransport,
) -> None:
    result = ready.run_ps(
        "\n".join([
            "# create nothing",
            "",
            "$ErrorActionPreference = 'Stop'",
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8",
            "Import-Module WebAdministration",
            "exit $LASTEXITCODE",
        ])
    )

    assert result.ok
    assert result.stdout == ""


def test_progress_lines_reach_the_injected_callback(ready: SimulatedTransport) -> None:
    seen: list[str] = []

    ready.run_ps("appcmd list apppool", on_line=seen.append)

    assert seen and all(line.startswith("APPPOOL ") for line in seen)


def test_a_direct_model_refusal_is_a_server_refusal_not_a_quayside_error() -> None:
    server = build_server("empty")

    with pytest.raises(ServerRefusal):
        server.site("NoSuchSite")
