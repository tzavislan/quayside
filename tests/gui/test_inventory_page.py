"""
The inventory page against the modelled nine-site estate: what it shows and what it refuses to.

Every test here rides the simulated transport, so the whole stage — collect, parse, index, render
— runs with no server, no credentials and no display. The assertions that matter are the ones
about *distinctions*: a stopped site is not a running one, a stale URL ACL is not a live listener,
and a site this tool did not create is marked read-only however harmless it looks.

Colours are asserted through `severity_color`, never as literals. A test carrying its own hex
would still pass after the palette drifted apart from the meaning it encodes.

TAGS: gui-tests, pyside6, offscreen, inventory, port-conflict, screenshots, scenario
LINKS:
- src/quayside/ui/pages/inventory_page.py — the page under test
- src/quayside/ui/widgets/evidence_table.py — the grid the row assertions read from
- src/quayside/controllers/inventory_controller.py — the judgements these tests pin down
- tests/fixtures/inventory/crowded_server.json — the capture behind the `crowded` scenario
- tests/gui/README.md — the conventions this module follows
"""

from __future__ import annotations

import copy
import json
import os
import shutil
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

from quayside.controllers.app_controller import AppController, AppOptions
from quayside.controllers.inventory_controller import (
    CERT_CRITICAL_DAYS,
    CERT_WATCH_DAYS,
    STALE_AFTER,
    InventoryController,
    describe_age,
    expiry_severity,
    snapshot_age,
    staleness_note,
)
from quayside.core.inventory import parse_excluded_port_ranges, parse_inventory
from quayside.core.models import DeploymentRecord, InventorySnapshot
from quayside.core.safety import OwnershipRegistry
from quayside.ui.pages.inventory_page import InventoryPage
from quayside.ui.theme import DARK, apply_theme, severity_color

pytestmark = pytest.mark.gui

# Same reason as tests/gui/test_shell.py: the offscreen platform builds its font database from
# QT_QPA_FONTDIR alone, and with none set every glyph in a screenshot is an empty box.
_SYSTEM_FONT_DIR = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
if _SYSTEM_FONT_DIR.is_dir():
    os.environ.setdefault("QT_QPA_FONTDIR", str(_SYSTEM_FONT_DIR))

COLLECTOR_COMMAND = r"& 'C:\quayside\tools\inventory.ps1'"
TICKET = "inventory-page"

# Names from the capture, used where a test is about one specific object on that estate.
STOPPED_SITE = "Alpha.ApiSite"
PROXY_SITE = "BetaApp"
PROXY_PORT = "3001"
SHARED_POOL = "DefaultAppPool"
EXPIRING_SUBJECT = "CN=game.beta-example.com"


@pytest.fixture
def controller(qtbot: object) -> Iterator[AppController]:
    """
    A controller in simulated mode, with a log interval short enough to keep tests brisk.

    TAGS: gui-tests, fixtures, scenario
    """
    del qtbot  # requested so a QApplication exists before any QObject is constructed
    built = AppController(AppOptions(simulated=True, log_interval_ms=10))
    yield built
    built.shutdown()


@pytest.fixture
def connected(controller: AppController) -> AppController:
    """
    The same controller with a channel open onto the crowded estate.

    TAGS: gui-tests, fixtures, transport, scenario
    """
    controller.open_transport()
    return controller


@pytest.fixture
def page(qtbot: object, controller: AppController) -> InventoryPage:
    """
    The page with nothing collected yet, registered with qtbot for teardown.

    TAGS: gui-tests, fixtures
    """
    built = InventoryPage(controller)
    qtbot.addWidget(built)
    return built


@pytest.fixture
def loaded(qtbot: object, connected: AppController) -> InventoryPage:
    """
    The page after one successful collection against the nine-site estate.

    TAGS: gui-tests, fixtures, inventory, scenario
    """
    built = InventoryPage(connected)
    qtbot.addWidget(built)
    with qtbot.waitSignal(built.inventory.loaded, timeout=10000):
        built.refresh()
    return built


@pytest.fixture
def raw_document(connected: AppController) -> dict:
    """
    The collector document the simulated estate answers with, for tests that doctor it.

    TAGS: gui-tests, fixtures, inventory, test-data
    """
    transport = connected.transport
    assert transport is not None
    return json.loads(transport.run_ps(COLLECTOR_COMMAND).stdout)


@pytest.fixture
def themed(qapp: QApplication) -> Iterator[QApplication]:
    """
    Apply the dark theme to the shared application and put it back afterwards.

    TAGS: gui-tests, fixtures, design
    """
    style = qapp.style().objectName()
    palette = qapp.palette()
    sheet = qapp.styleSheet()
    font = qapp.font()
    apply_theme(qapp)
    yield qapp
    qapp.setStyle(style)
    qapp.setPalette(palette)
    qapp.setStyleSheet(sheet)
    qapp.setFont(font)


def _row_by(page: InventoryPage, key: str, column: str, value: str) -> int:
    """
    Find the row whose named column holds `value`, or fail the test naming what was there.

    Rows are located by content rather than by index because the tables sort, and an index that
    happened to be right today would silently start asserting about a different row.

    TAGS: gui-tests, lookup
    """
    table = page.table(key)
    assert table is not None, f"no {key} tab"
    texts = table.column_texts(column)
    for index, text in enumerate(texts):
        if text == value:
            return index
    pytest.fail(f"no row in {key}.{column} equal to {value!r}; saw {texts}")


def _cell_color(page: InventoryPage, key: str, row: int, column: str) -> str:
    """
    The foreground colour of one cell, as a `#rrggbb` string.

    TAGS: gui-tests, presentation, contrast
    """
    table = page.table(key)
    assert table is not None
    item = table.cell(row, table.column_index(column))
    assert item is not None
    return item.foreground().color().name()


# --------------------------------------------------------------------------------------
# Before anything is collected
# --------------------------------------------------------------------------------------


def test_the_page_offers_five_tabs_before_it_has_read_anything(page: InventoryPage) -> None:
    """
    All five tabs exist from construction, and each says it has read nothing rather than nothing.

    TAGS: gui-tests, navigation, ux
    """
    assert page.table_keys == ("sites", "pools", "certificates", "ports", "node")
    assert page.tabs.count() == 5
    for key in page.table_keys:
        table = page.table(key)
        assert table is not None
        assert table.is_empty
        assert "Refresh" in table.empty_text
    assert page.header.age_text == "No inventory collected yet."


def test_the_page_reads_nothing_until_it_is_asked_to(page: InventoryPage) -> None:
    """
    Constructing the page contacts no server: reading a stranger's box is an explicit act.

    TAGS: gui-tests, inventory, read-only, safety
    """
    assert page.inventory.snapshot is None
    assert page.inventory.is_busy is False


def test_refresh_with_no_channel_open_explains_itself(
    page: InventoryPage, qtbot: object
) -> None:
    """
    Pressing Refresh with nothing connected reports a reason instead of raising or hanging.

    TAGS: gui-tests, error-handling, ux
    """
    with qtbot.waitSignal(page.inventory.failed, timeout=2000) as blocker:
        page.header.refresh_button.click()

    assert "No server is connected" in blocker.args[0]
    assert page.inventory.snapshot is None
    assert page.header.summary_text.startswith("No server is connected")


# --------------------------------------------------------------------------------------
# Sites
# --------------------------------------------------------------------------------------


def test_the_nine_site_estate_arrives_intact(loaded: InventoryPage) -> None:
    """
    Nine sites, named, with the header reporting the machine they came from.

    TAGS: gui-tests, inventory, site, scenario
    """
    snapshot = loaded.inventory.snapshot
    assert snapshot is not None
    assert len(snapshot.sites) == 9

    sites = loaded.table("sites")
    assert sites is not None
    assert sites.table.rowCount() == 9
    names = set(sites.column_texts("Site"))
    assert {"alpha-example.com", PROXY_SITE, STOPPED_SITE} <= names
    assert "WIN-EXAMPLE01" in loaded.header.target_text
    assert "9 sites" in loaded.header.summary_text


def test_every_site_this_tool_did_not_create_is_marked_read_only(loaded: InventoryPage) -> None:
    """
    With an empty ownership registry, all nine badges say read-only and are coloured as a warning.

    This is the conservative reading and the only safe one: the estate belongs to somebody whose
    business is running on it.

    TAGS: gui-tests, ownership-registry, safety, presentation
    """
    sites = loaded.table("sites")
    assert sites is not None
    badges = sites.column_texts("Ownership")
    assert len(badges) == 9
    assert all(badge.startswith("read-only") for badge in badges), badges
    row = _row_by(loaded, "sites", "Site", "alpha-example.com")
    assert _cell_color(loaded, "sites", row, "Ownership") == severity_color("warn")


def test_a_site_in_the_ownership_registry_is_badged_as_ours(loaded: InventoryPage) -> None:
    """
    Claiming a site in the registry re-badges it without collecting the inventory again.

    TAGS: gui-tests, ownership-registry, presentation
    """
    registry = OwnershipRegistry("simulated").claim(
        DeploymentRecord(
            server_profile_id="simulated",
            site_name=PROXY_SITE,
            app_pool_name=PROXY_SITE,
            deploy_root=Path(r"C:\quayside\sites\betaapp"),
        ),
        adopting=None,
    )
    loaded.inventory.set_ownership(registry)

    row = _row_by(loaded, "sites", "Site", PROXY_SITE)
    sites = loaded.table("sites")
    assert sites is not None
    assert sites.column_texts("Ownership")[row] == "quayside"
    assert _cell_color(loaded, "sites", row, "Ownership") == severity_color("pass")


def test_a_stopped_site_is_shown_as_still_holding_its_bindings(loaded: InventoryPage) -> None:
    """
    The stopped site reads Stopped, is coloured as a warning, and says why that is not "free".

    TAGS: gui-tests, stopped-site, port-conflict, presentation
    """
    row = _row_by(loaded, "sites", "Site", STOPPED_SITE)
    sites = loaded.table("sites")
    assert sites is not None
    assert sites.column_texts("State")[row] == "Stopped"
    assert _cell_color(loaded, "sites", row, "State") == severity_color("warn")

    item = sites.cell(row, sites.column_index("State"))
    assert item is not None
    assert "reclaims its ports" in item.toolTip()


def test_a_reverse_proxy_names_the_loopback_port_it_forwards_to(loaded: InventoryPage) -> None:
    """
    An `arr-proxy` site shows its loopback port, which no binding, socket or HTTP.sys table names.

    TAGS: gui-tests, hosting-pattern, proxy-target, port-conflict
    """
    row = _row_by(loaded, "sites", "Site", PROXY_SITE)
    sites = loaded.table("sites")
    assert sites is not None
    pattern = sites.column_texts("Hosting pattern")[row]
    assert "reverse proxy" in pattern
    assert PROXY_PORT in pattern


# --------------------------------------------------------------------------------------
# Application pools
# --------------------------------------------------------------------------------------


def test_no_managed_code_is_rendered_as_the_phrase_iis_means(loaded: InventoryPage) -> None:
    """
    A pool with an empty managedRuntimeVersion reads "No Managed Code", never as a blank cell.

    TAGS: gui-tests, app-pool, no-managed-code, presentation
    """
    pools = loaded.table("pools")
    assert pools is not None
    runtimes = pools.column_texts("Runtime")
    assert "" not in runtimes, runtimes
    assert "No Managed Code" in runtimes

    snapshot = loaded.inventory.snapshot
    assert snapshot is not None
    expected = sum(1 for pool in snapshot.app_pools if pool.is_no_managed_code)
    assert runtimes.count("No Managed Code") == expected


def test_a_pool_several_sites_share_is_flagged_as_server_global(loaded: InventoryPage) -> None:
    """
    A shared pool shows its site count as a warning, because recycling it restarts all of them.

    TAGS: gui-tests, app-pool, risk, server-global
    """
    row = _row_by(loaded, "pools", "Pool", SHARED_POOL)
    pools = loaded.table("pools")
    assert pools is not None
    assert int(pools.column_texts("Sites")[row]) > 1
    assert _cell_color(loaded, "pools", row, "Sites") == severity_color("warn")

    item = pools.cell(row, pools.column_index("Sites"))
    assert item is not None
    assert "server-global" in item.toolTip()


# --------------------------------------------------------------------------------------
# Certificates
# --------------------------------------------------------------------------------------


def test_expiry_severity_separates_expired_from_soon_from_healthy() -> None:
    """
    The thresholds: unknown is never green, and a healthy certificate is never coloured.

    TAGS: gui-tests, certificate, expiry, severity
    """
    assert expiry_severity(None) == "info"
    assert expiry_severity(-1) == "fail"
    assert expiry_severity(CERT_CRITICAL_DAYS) == "fail"
    assert expiry_severity(CERT_CRITICAL_DAYS + 1) == "warn"
    assert expiry_severity(CERT_WATCH_DAYS) == "warn"
    assert expiry_severity(CERT_WATCH_DAYS + 1) == ""


def test_the_certificate_nearest_expiry_is_highlighted(loaded: InventoryPage) -> None:
    """
    The capture's five-week certificate is coloured, and a certificate years out is not.

    The colour is derived from the same public helper the controller uses, so this pins down the
    wiring rather than restating a threshold that would then exist in two places.

    TAGS: gui-tests, certificate, expiry, presentation, scenario
    """
    snapshot = loaded.inventory.snapshot
    assert snapshot is not None
    soonest = min(
        (cert for cert in snapshot.certificates if cert.days_until_expiry is not None),
        key=lambda cert: cert.days_until_expiry,
    )
    assert soonest.subject == EXPIRING_SUBJECT
    assert soonest.days_until_expiry is not None and soonest.days_until_expiry < CERT_WATCH_DAYS

    certificates = loaded.table("certificates")
    assert certificates is not None
    # Sorted by remaining life, so the one closest to expiry is the row an operator reads first.
    assert certificates.column_texts("Subject")[0] == EXPIRING_SUBJECT

    row = _row_by(loaded, "certificates", "Subject", EXPIRING_SUBJECT)
    expected = severity_color(expiry_severity(soonest.days_until_expiry))
    assert _cell_color(loaded, "certificates", row, "Remaining") == expected
    assert _cell_color(loaded, "certificates", row, "Expires") == expected
    assert expected != DARK.text

    furthest = max(
        (cert for cert in snapshot.certificates if cert.days_until_expiry is not None),
        key=lambda cert: cert.days_until_expiry,
    )
    if furthest.days_until_expiry is not None and furthest.days_until_expiry > CERT_WATCH_DAYS:
        far_row = _row_by(loaded, "certificates", "Subject", furthest.subject)
        assert _cell_color(loaded, "certificates", far_row, "Remaining") != expected


def test_a_certificate_binding_says_whether_it_is_sni_or_ip_based(loaded: InventoryPage) -> None:
    """
    The binding column distinguishes hostname-scoped bindings from ones owning a whole address.

    TAGS: gui-tests, certificate, sni, http-sys
    """
    certificates = loaded.table("certificates")
    assert certificates is not None
    bindings = certificates.column_texts("HTTP.sys binding")
    assert any(text.startswith("SNI ") for text in bindings), bindings
    assert any("IP-based" in text or text == "not bound" for text in bindings), bindings


# --------------------------------------------------------------------------------------
# Ports
# --------------------------------------------------------------------------------------


def test_the_port_table_keeps_all_four_sources_apart(loaded: InventoryPage) -> None:
    """
    Every one of the four collection sources appears in its own column, with a row per claim.

    TAGS: gui-tests, port-conflict, union, http-sys, url-acl, tcp-listener
    """
    snapshot = loaded.inventory.snapshot
    assert snapshot is not None
    ports = loaded.table("ports")
    assert ports is not None
    assert ports.table.rowCount() == len(snapshot.port_claims)

    sources = set(ports.column_texts("Source"))
    assert {
        "IIS binding",
        "HTTP.sys URL group",
        "HTTP.sys URL ACL",
        "TCP listener",
    } <= sources, sources


def test_a_stale_reservation_and_a_live_listener_are_different_colours(
    loaded: InventoryPage,
) -> None:
    """
    A URL ACL nothing is behind warns; a socket held right now fails. The two never share a colour.

    Flattening this distinction is the failure this table exists to prevent: one is cleared with a
    single `netsh` command and never blocked anything, the other means the port belongs to
    somebody else's running service.

    TAGS: gui-tests, port-conflict, stale-reservation, tcp-listener, safety
    """
    ports = loaded.table("ports")
    assert ports is not None
    status_column = ports.column_index("Status")
    statuses = ports.column_texts("Status")

    assert "reserved, nothing listening" in statuses
    assert "in use" in statuses

    stale_row = statuses.index("reserved, nothing listening")
    live_row = statuses.index("in use")
    stale = ports.cell(stale_row, status_column)
    live = ports.cell(live_row, status_column)
    assert stale is not None and live is not None
    assert stale.foreground().color().name() == severity_color("warn")
    assert live.foreground().color().name() == severity_color("fail")
    assert stale.foreground().color().name() != live.foreground().color().name()
    assert "netsh http delete urlacl" in stale.toolTip()


def test_http_sys_fronting_port_80_is_not_painted_as_a_conflict(loaded: InventoryPage) -> None:
    """
    HTTP.sys holding 80 is how nine sites share it, and is never coloured as a blocked port.

    Painting it red would make the only two ports that matter on an IIS box look permanently
    unusable, and an operator who learns to ignore red on this table has lost the real conflicts
    with it.

    TAGS: gui-tests, port-conflict, http-sys, url-group, safety
    """
    ports = loaded.table("ports")
    assert ports is not None
    statuses = ports.column_texts("Status")
    assert "HTTP.sys, shared" in statuses

    row = statuses.index("HTTP.sys, shared")
    assert ports.column_texts("Port")[row] in {"80", "443"}
    assert _cell_color(loaded, "ports", row, "Status") == severity_color("info")
    assert _cell_color(loaded, "ports", row, "Status") != severity_color("fail")
    assert "shared through HTTP.sys" in ports.note_text


def test_a_proxy_target_is_reported_as_its_own_kind_of_claim(loaded: InventoryPage) -> None:
    """
    A loopback port harvested from a rewrite rule is neither "in use" nor a reservation.

    TAGS: gui-tests, port-conflict, proxy-target, reverse-proxy
    """
    ports = loaded.table("ports")
    assert ports is not None
    statuses = ports.column_texts("Status")
    assert "proxy target" in statuses

    row = statuses.index("proxy target")
    assert ports.column_texts("Port")[row] in {"3000", "3001", "5000", "5050", "5100", "41236"}
    assert _cell_color(loaded, "ports", row, "Status") == severity_color("warn")


def test_the_ports_note_reports_the_windows_reserved_ranges(loaded: InventoryPage) -> None:
    """
    The excluded ranges are stated, because a port inside one refuses to bind with no message.

    TAGS: gui-tests, excluded-port-range, hyper-v, port-conflict
    """
    ports = loaded.table("ports")
    registry = loaded.inventory.port_registry
    assert ports is not None and registry is not None
    assert "Windows reserves" in ports.note_text
    assert registry.excluded_ranges != ()


# --------------------------------------------------------------------------------------
# Node
# --------------------------------------------------------------------------------------


def test_the_node_tab_shows_the_runtime_the_processes_and_the_services(
    loaded: InventoryPage,
) -> None:
    """
    Installations, running processes with their command lines, and the services supervising them.

    TAGS: gui-tests, node, process, service
    """
    snapshot = loaded.inventory.snapshot
    assert snapshot is not None
    node = loaded.table("node")
    assert node is not None

    kinds = node.column_texts("Kind")
    assert kinds.count("process") == len(snapshot.node_processes)
    assert kinds.count("service") == len(snapshot.node_services)
    assert "installation" in kinds

    commands = node.column_texts("Path or command line")
    assert any("server.js" in text for text in commands), commands
    assert any(text.lower().endswith("node.exe") for text in commands), commands
    assert "Node v" in node.note_text


# --------------------------------------------------------------------------------------
# Age and staleness
# --------------------------------------------------------------------------------------


def test_a_fresh_snapshot_reads_as_current(loaded: InventoryPage) -> None:
    """
    A snapshot collected seconds ago says so, and is not dressed up as anything more.

    TAGS: gui-tests, inventory, staleness
    """
    text, severity = loaded.inventory.age_line()
    assert severity == "pass"
    assert "Collected just now" in text
    assert loaded.header.age_text == text


def test_describe_age_speaks_in_the_units_a_person_would() -> None:
    """
    Minutes, hours and days, singular where it should be, and no negative durations.

    TAGS: gui-tests, presentation, timestamp
    """
    assert describe_age(timedelta(seconds=5)) == "just now"
    assert describe_age(timedelta(minutes=1)) == "1 minute ago"
    assert describe_age(timedelta(minutes=12)) == "12 minutes ago"
    assert describe_age(timedelta(hours=3)) == "3 hours ago"
    assert describe_age(timedelta(days=2)) == "2 days ago"
    assert describe_age(timedelta(seconds=-30)) == "just now"


def _aged_snapshot(document: dict, age: timedelta) -> InventorySnapshot:
    """
    Parse the collector document as though it had been collected `age` ago.

    TAGS: gui-tests, inventory, test-data, timestamp
    """
    doctored = copy.deepcopy(document)
    when = datetime.now(timezone.utc) - age
    doctored["collectedAt"] = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    return parse_inventory(doctored, server_profile_id="simulated")


def test_a_snapshot_older_than_the_window_says_stale_in_the_header(
    page: InventoryPage, raw_document: dict
) -> None:
    """
    Past `STALE_AFTER` the header uses the word, not merely a larger number of minutes.

    A plan built from a stale picture describes a server that may no longer be shaped that way,
    and "collected 42 minutes ago" is a fact an operator reads straight past.

    TAGS: gui-tests, inventory, staleness, safety
    """
    snapshot = _aged_snapshot(raw_document, STALE_AFTER + timedelta(minutes=27))
    page.inventory.apply_snapshot(snapshot, parse_excluded_port_ranges(raw_document))

    text, severity = page.inventory.age_line()
    assert "stale" in text.lower()
    assert severity == "fail"
    assert page.header.age_text == text
    assert snapshot_age(snapshot) > STALE_AFTER


def test_an_ageing_snapshot_asks_to_be_confirmed_rather_than_condemned(
    raw_document: dict,
) -> None:
    """
    Between fresh and stale the snapshot is usable and says what to do about it.

    TAGS: gui-tests, inventory, staleness
    """
    snapshot = _aged_snapshot(raw_document, timedelta(minutes=9))
    text, severity = staleness_note(snapshot)
    assert severity == "warn"
    assert "9 minutes ago" in text
    assert "confirm" in text.lower()


def test_the_age_line_is_recomputed_without_a_new_snapshot(
    page: InventoryPage, raw_document: dict, qtbot: object
) -> None:
    """
    The controller re-emits an age change on its own timer, so a page left open ages honestly.

    TAGS: gui-tests, inventory, staleness, ux
    """
    page.inventory.apply_snapshot(_aged_snapshot(raw_document, timedelta(minutes=1)))
    assert "1 minute ago" in page.header.age_text

    page.inventory.apply_snapshot(_aged_snapshot(raw_document, STALE_AFTER * 4))
    with qtbot.waitSignal(page.inventory.age_changed, timeout=1000):
        page.inventory.age_changed.emit()
    assert "stale" in page.header.age_text.lower()


# --------------------------------------------------------------------------------------
# Collection lifecycle
# --------------------------------------------------------------------------------------


def test_the_header_shows_the_collection_running_and_then_stops(
    qtbot: object, connected: AppController
) -> None:
    """
    Busy while the worker runs, idle afterwards, with the button refusing a second request.

    TAGS: gui-tests, execution, ux
    """
    built = InventoryPage(connected)
    qtbot.addWidget(built)

    with qtbot.waitSignal(built.inventory.started, timeout=2000):
        built.refresh()
    assert built.header.is_busy
    assert built.header.refresh_button.isEnabled() is False
    assert built.inventory.refresh() is None, "a second collection must be refused"

    with qtbot.waitSignal(built.inventory.loaded, timeout=10000):
        pass
    qtbot.waitUntil(lambda: built.header.is_busy is False, timeout=2000)
    assert built.header.refresh_button.isEnabled()
    assert built.inventory.is_busy is False


def test_collecting_twice_replaces_the_tables_rather_than_appending(
    loaded: InventoryPage, qtbot: object
) -> None:
    """
    A second read produces the same nine rows, not eighteen.

    TAGS: gui-tests, inventory, presentation, regression
    """
    sites = loaded.table("sites")
    assert sites is not None
    assert sites.table.rowCount() == 9

    with qtbot.waitSignal(loaded.inventory.loaded, timeout=10000):
        loaded.refresh()
    assert sites.table.rowCount() == 9
    assert sites.column_titles == ("Site", "State", "Bindings", "Hosting pattern", "Ownership")


def test_the_controller_runs_without_a_page_at_all(
    qtbot: object, connected: AppController
) -> None:
    """
    The whole stage is drivable with no widget, which is what keeps the judgements testable.

    TAGS: gui-tests, controllers, layering
    """
    del qtbot
    inventory = InventoryController(connected)
    tables = inventory.tables()
    assert set(tables) == {"sites", "pools", "certificates", "ports", "node"}
    assert all(model.row_count == 0 for model in tables.values())
    assert inventory.age_line()[1] == "info"


# --------------------------------------------------------------------------------------
# Screenshots
# --------------------------------------------------------------------------------------


def _capture(qtbot: object, widget: InventoryPage, artifacts_dir: Path, state: str) -> Path:
    """
    Render the page offscreen and copy the capture to `tests/_artifacts/<ticket>/<state>.png`.

    TAGS: gui-tests, screenshots, artifacts, visual-review
    """
    widget.resize(1180, 720)
    widget.show()
    qtbot.waitExposed(widget)
    captured = qtbot.screenshot(widget)
    destination = artifacts_dir / TICKET / f"{state}.png"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(captured, destination)
    assert destination.stat().st_size > 0
    return destination


def test_the_empty_state_renders_offscreen(
    page: InventoryPage, themed: QApplication, qtbot: object, artifacts_dir: Path
) -> None:
    """
    Capture the page before anything has been read, for review.

    TAGS: gui-tests, screenshots, visual-review, ux
    """
    del themed
    _capture(qtbot, page, artifacts_dir, "empty")


def test_the_loading_state_renders_offscreen(
    qtbot: object, connected: AppController, themed: QApplication, artifacts_dir: Path
) -> None:
    """
    Capture the page while a collection is in flight, busy bar and disabled button included.

    TAGS: gui-tests, screenshots, visual-review, execution
    """
    del themed
    built = InventoryPage(connected)
    qtbot.addWidget(built)
    built.inventory.started.connect(lambda: _capture(qtbot, built, artifacts_dir, "loading"))
    with qtbot.waitSignal(built.inventory.loaded, timeout=10000):
        built.refresh()
    assert (artifacts_dir / TICKET / "loading.png").is_file()


def test_the_populated_page_renders_offscreen(
    loaded: InventoryPage, themed: QApplication, qtbot: object, artifacts_dir: Path
) -> None:
    """
    Capture each of the five tabs against the nine-site estate.

    TAGS: gui-tests, screenshots, visual-review, inventory
    """
    del themed
    for key in loaded.table_keys:
        assert loaded.select_tab(key)
        _capture(qtbot, loaded, artifacts_dir, f"populated-{key}")
    assert loaded.select_tab("nothing-of-the-sort") is False
