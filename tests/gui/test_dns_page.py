"""
The DNS stage: what it shows, what it refuses to do on its own, and what it always says.

Every test injects a stand-in resolver. Nothing here reaches a name server, both because a suite
whose result depends on the internet fails for reasons nobody can act on, and because the point
under test is the page's behaviour rather than the state of anybody's zone.

Two properties are asserted harder than the rest. The page performs **no lookup until somebody
presses the button** — a stage that queried DNS because a nav entry was clicked would be acting
against infrastructure nobody asked us to touch. And the **propagation caveat is always on screen**,
including under a clean result, because the operator who sees every row green has still not
established that anyone else does.

Colours are asserted through `severity_color`, never as literals, so a test cannot keep passing
after the palette has drifted away from the meaning it encodes.

TAGS: gui-tests, pyside6, offscreen, dns, resolution, screenshots
LINKS:
- src/quayside/ui/pages/dns_page.py — the page under test
- src/quayside/controllers/dns_controller.py — the judgements and cells these tests pin down
- src/quayside/ui/widgets/evidence_table.py — the grid the row assertions read from
- tests/gui/README.md — the conventions this module follows
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication, QLabel

from quayside.controllers.app_controller import AppController, AppOptions
from quayside.controllers.dns_controller import PROPAGATION_NOTE, DnsController, split_hosts
from quayside.core.dns import HostResolution
from quayside.core.models import Severity
from quayside.ui.pages.dns_page import NO_RECORDS_NOTE, DnsPage
from quayside.ui.theme import apply_theme, severity_color

pytestmark = pytest.mark.gui

# Same reason as tests/gui/test_shell.py: the offscreen platform builds its font database from
# QT_QPA_FONTDIR alone, and with none set every glyph in a screenshot is an empty box.
_SYSTEM_FONT_DIR = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
if _SYSTEM_FONT_DIR.is_dir():
    os.environ.setdefault("QT_QPA_FONTDIR", str(_SYSTEM_FONT_DIR))

TICKET = "dns-page"

HERE = "203.0.113.10"
ELSEWHERE = "198.51.100.7"
APEX = "example.com"
WWW = "www.example.com"

WAIT_MS = 10000


def resolver(answers: dict[str, list[str]], *, broken: set[str] | None = None):
    """
    A `Resolver` answering from a table, with an optional set of names whose lookup fails.

    The two are separate because "no address record" and "the lookup did not complete" are the
    distinction this whole stage exists to keep, and a stand-in that could not express both would
    make the page's most important behaviour untestable.

    TAGS: gui-tests, fixtures, dns, test-infrastructure
    """
    failing = broken or set()

    def resolve(host: str, *, expected=(), timeout: float = 5.0) -> HostResolution:
        del timeout
        if host in failing:
            return HostResolution(host=host, expected=tuple(expected), error="SERVFAIL")
        found = tuple(answers.get(host, ()))
        return HostResolution(
            host=host,
            addresses=found,
            expected=tuple(expected),
            unresolved=not found,
        )

    return resolve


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


def build_page(
    qtbot: object,
    controller: AppController,
    answers: dict[str, list[str]],
    *,
    broken: set[str] | None = None,
) -> DnsPage:
    """
    A page wired to a stand-in resolver, registered with qtbot for teardown.

    TAGS: gui-tests, fixtures, dns
    """
    dns = DnsController(controller, resolve=resolver(answers, broken=broken))
    built = DnsPage(controller, dns)
    qtbot.addWidget(built)
    return built


def ask(qtbot: object, page: DnsPage, hosts: str, server: str) -> DnsPage:
    """
    Fill the form, press Check now, and wait for the pass to complete.

    TAGS: gui-tests, dns, execution
    """
    page.hosts_edit.setText(hosts)
    page.server_edit.setText(server)
    with qtbot.waitSignal(page.dns.checked, timeout=WAIT_MS):
        page.check_button.click()
    return page


@pytest.fixture
def page(qtbot: object, controller: AppController) -> DnsPage:
    """
    The page with nothing looked up yet.

    TAGS: gui-tests, fixtures
    """
    return build_page(qtbot, controller, {APEX: [HERE], WWW: [HERE]})


@pytest.fixture
def pointed_here(qtbot: object, controller: AppController) -> DnsPage:
    """
    Both names already resolve to the server the deployment is going to.

    TAGS: gui-tests, fixtures, dns
    """
    built = build_page(qtbot, controller, {APEX: [HERE], WWW: [HERE]})
    return ask(qtbot, built, f"{APEX}, {WWW}", HERE)


@pytest.fixture
def pointed_elsewhere(qtbot: object, controller: AppController) -> DnsPage:
    """
    The apex still points at the old host and `www` does not resolve at all.

    TAGS: gui-tests, fixtures, dns
    """
    built = build_page(qtbot, controller, {APEX: [ELSEWHERE]})
    return ask(qtbot, built, f"{APEX}, {WWW}", HERE)


def column(page: DnsPage, name: str) -> list[str]:
    """
    Every value in one column of the host grid, top to bottom.

    TAGS: gui-tests, dns, lookup
    """
    return list(page.table.column_texts(name))


def cell_color(page: DnsPage, row: int, name: str) -> str:
    """
    The foreground colour of one grid cell, as a `#rrggbb` string.

    TAGS: gui-tests, dns, presentation, contrast
    """
    item = page.table.cell(row, page.table.column_index(name))
    assert item is not None
    return item.foreground().color().name()


def row_index(page: DnsPage, host: str) -> int:
    """
    The grid row for one host, failing with what was actually there rather than an IndexError.

    TAGS: gui-tests, lookup
    """
    hosts = column(page, "Host")
    if host not in hosts:
        pytest.fail(f"no row for {host!r}; saw {hosts}")
    return hosts.index(host)


# --------------------------------------------------------------------------------------
# Nothing happens until it is asked for
# --------------------------------------------------------------------------------------


def test_the_page_looks_nothing_up_when_it_is_merely_opened(page: DnsPage) -> None:
    """
    Opening a stage is not consent to query anything. A page that resolved on construction would
    make a record's state look as though it were moving on its own.
    """
    assert page.dns.outcome is None
    assert page.table.is_empty
    assert "Nothing has been looked up" in page.verdict_text


def test_the_button_is_shut_until_there_is_a_name_to_check(page: DnsPage) -> None:
    assert not page.check_button.isEnabled()

    page.hosts_edit.setText(APEX)

    assert page.check_button.isEnabled()


def test_the_empty_grid_says_what_it_is_waiting_for(page: DnsPage) -> None:
    """
    "Nothing yet" and "nothing to show" are different facts, and an operator who cannot tell them
    apart does not know whether the tool is working.
    """
    assert "No host names yet" in page.dns.table().empty_note

    page.hosts_edit.setText(APEX)

    assert "Press Check now" in page.dns.table().empty_note


def test_the_records_block_explains_its_own_emptiness(page: DnsPage) -> None:
    assert page.records_text == NO_RECORDS_NOTE


# --------------------------------------------------------------------------------------
# A clean result
# --------------------------------------------------------------------------------------


def test_a_name_that_already_points_here_is_drawn_as_a_pass(pointed_here: DnsPage) -> None:
    index = row_index(pointed_here, APEX)

    assert column(pointed_here, "Verdict")[index] == "Points here"
    assert cell_color(pointed_here, index, "Verdict") == severity_color("pass")


def test_a_clean_run_still_shows_the_propagation_caveat(pointed_here: DnsPage) -> None:
    """
    It is exactly as true of a clean result. Seeing every row green establishes what this resolver
    thinks right now, and nothing whatever about what everybody else's cache holds.
    """
    caveat = pointed_here.findChild(QLabel, "dnsPropagationNote")

    assert caveat is not None
    assert caveat.text() == PROPAGATION_NOTE
    assert not caveat.isHidden()


def test_a_clean_run_reads_as_a_pass_and_is_coloured_like_one(pointed_here: DnsPage) -> None:
    verdict = pointed_here.dns.verdict
    assert verdict is not None
    assert verdict.severity is Severity.PASS
    assert pointed_here.verdict_color == severity_color("pass")


def test_the_page_says_which_address_the_verdict_was_measured_against(
    pointed_here: DnsPage,
) -> None:
    """
    "Points elsewhere" is only checkable by somebody who can see what "here" was taken to mean.
    """
    outcome = pointed_here.dns.outcome
    assert outcome is not None
    assert outcome.server.ipv4 == (HERE,)
    assert HERE in outcome.server.source


# --------------------------------------------------------------------------------------
# Everything that is not a clean result
# --------------------------------------------------------------------------------------


def test_a_name_pointing_at_the_old_host_warns_and_shows_both_addresses(
    pointed_elsewhere: DnsPage,
) -> None:
    index = row_index(pointed_elsewhere, APEX)

    assert column(pointed_elsewhere, "Verdict")[index] == "Points elsewhere"
    assert column(pointed_elsewhere, "Currently resolves to")[index] == ELSEWHERE
    assert HERE in column(pointed_elsewhere, "Record required")[index]
    assert cell_color(pointed_elsewhere, index, "Verdict") == severity_color("warn")


def test_a_name_with_no_record_reads_as_not_resolving_rather_than_as_an_error(
    pointed_elsewhere: DnsPage,
) -> None:
    """
    The ordinary state of a hostname nobody has cut over yet. Drawing it as a failure would train
    the operator to ignore the row that means something.
    """
    index = row_index(pointed_elsewhere, WWW)

    assert column(pointed_elsewhere, "Verdict")[index] == "Does not resolve"
    assert column(pointed_elsewhere, "Currently resolves to")[index] == "does not resolve"


def test_a_lookup_that_did_not_complete_is_told_apart_from_a_negative_answer(
    qtbot: object, controller: AppController
) -> None:
    """
    A broken resolver is an unanswered question. Reporting it as "your DNS is wrong" sends the
    operator to edit a zone that was already correct.
    """
    built = build_page(qtbot, controller, {}, broken={APEX})
    ask(qtbot, built, APEX, HERE)
    index = row_index(built, APEX)

    assert column(built, "Verdict")[index] == "Lookup failed"
    assert cell_color(built, index, "Verdict") == severity_color("fail")


def test_the_verdict_says_the_site_will_be_unreachable_until_the_record_changes(
    pointed_elsewhere: DnsPage,
) -> None:
    assert "unreachable" in pointed_elsewhere.verdict_text
    assert pointed_elsewhere.verdict_color == severity_color("warn")


def test_no_dns_answer_ever_stops_anything(pointed_elsewhere: DnsPage) -> None:
    """
    Deploying first and moving the record afterwards is a correct sequence. This stage reports on
    it and blocks nothing, which is the whole reason the verdict can be trusted rather than
    disabled.
    """
    verdict = pointed_elsewhere.dns.verdict
    assert verdict is not None
    assert verdict.severity is not Severity.FAIL
    assert not verdict.blocks


# --------------------------------------------------------------------------------------
# The records to create
# --------------------------------------------------------------------------------------


def test_www_is_offered_as_a_cname_onto_the_apex(pointed_here: DnsPage) -> None:
    block = pointed_here.records_text

    assert "CNAME" in block
    assert HERE in block
    index = row_index(pointed_here, WWW)
    assert column(pointed_here, "Record required")[index] == f"CNAME -> {APEX}"


def test_the_records_block_is_a_table_with_a_header(pointed_here: DnsPage) -> None:
    lines = pointed_here.records_text.splitlines()

    assert lines[0].split() == ["Type", "Name", "Value", "TTL"]
    assert len(lines) == 3


def test_records_cannot_be_written_without_an_address_and_the_page_says_so(
    qtbot: object, controller: AppController
) -> None:
    """
    A table of rows with an empty Value column reads as a tool that failed rather than as a
    question nobody has answered.
    """
    built = build_page(qtbot, controller, {})
    ask(qtbot, built, APEX, "web-01.example.com")

    assert built.records_text == NO_RECORDS_NOTE
    index = row_index(built, APEX)
    assert column(built, "Record required")[index] == "unknown"


# --------------------------------------------------------------------------------------
# Editing what is being asked
# --------------------------------------------------------------------------------------


def test_changing_the_question_discards_the_answer_to_the_previous_one(
    pointed_here: DnsPage,
) -> None:
    """
    A table showing yesterday's verdicts under today's hosts is worse than an empty one, because
    it looks like an answer.
    """
    pointed_here.hosts_edit.setText("other.example.com")

    assert pointed_here.dns.outcome is None
    assert pointed_here.table.is_empty


def test_host_names_are_accepted_however_an_operator_separates_them() -> None:
    assert split_hosts("example.com, www.example.com") == (APEX, WWW)
    assert split_hosts("Example.com.\nwww.example.com;example.com") == (APEX, WWW)
    assert split_hosts("   ") == ()


def test_a_failure_of_the_lookup_machinery_is_shown_and_the_rows_are_left_alone(
    pointed_here: DnsPage,
) -> None:
    """
    A crash in this code is not a verdict about a hostname, and the rows already on screen remain a
    true account of the moment they were taken.
    """
    before = column(pointed_here, "Verdict")

    pointed_here.dns.failed.emit("the resolver machinery fell over", RuntimeError("boom"))

    assert pointed_here.verdict_text == "the resolver machinery fell over"
    assert pointed_here.verdict_color == severity_color("fail")
    assert column(pointed_here, "Verdict") == before


# --------------------------------------------------------------------------------------
# Screenshots
# --------------------------------------------------------------------------------------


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


def _capture(qtbot: object, widget: DnsPage, artifacts_dir: Path, state: str) -> Path:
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
    page: DnsPage, themed: QApplication, qtbot: object, artifacts_dir: Path
) -> None:
    """
    TAGS: gui-tests, screenshots, visual-review
    """
    del themed
    _capture(qtbot, page, artifacts_dir, "empty")


def test_a_name_pointing_elsewhere_renders_offscreen(
    pointed_elsewhere: DnsPage, themed: QApplication, qtbot: object, artifacts_dir: Path
) -> None:
    """
    TAGS: gui-tests, screenshots, visual-review, dns
    """
    del themed
    _capture(qtbot, pointed_elsewhere, artifacts_dir, "points-elsewhere")


def test_a_clean_result_renders_offscreen(
    pointed_here: DnsPage, themed: QApplication, qtbot: object, artifacts_dir: Path
) -> None:
    """
    TAGS: gui-tests, screenshots, visual-review, dns
    """
    del themed
    _capture(qtbot, pointed_here, artifacts_dir, "points-here")
