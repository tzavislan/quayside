"""
The application shell: construction, navigation, batched output, and the simulated seam.

Everything here runs offscreen against the modelled nine-site estate, so the suite needs no
display, no server and no credentials. Assertions are on state and signals only — never on focus
or window activation, which behave differently with no window manager.

TAGS: gui-tests, pyside6, offscreen, screenshots, scenario
LINKS:
- src/quayside/ui/main_window.py — the shell under test
- src/quayside/controllers/logbus.py — the batching the log assertions prove
- src/quayside/controllers/app_controller.py — the --simulated seam every other test depends on
- tests/gui/README.md — the conventions this module follows
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from quayside.app import build_shell, create_application
from quayside.controllers.app_controller import AppController, AppOptions
from quayside.controllers.logbus import LogBus
from quayside.controllers.workers import FnWorker, WorkerPool, progress_keyword_for
from quayside.core.errors import ConfigurationError
from quayside.core.inventory import parse_inventory
from quayside.ui.main_window import PAGE_SPECS, MainWindow, PageSpec, PlaceholderPage
from quayside.ui.theme import DARK, apply_theme, severity_color, stylesheet
from quayside.ui.widgets.log_pane import LogPane

pytestmark = pytest.mark.gui

# The offscreen font database is pinned in tests/conftest.py, which every session imports.

# A command the simulated transport recognises as an invocation of the collector.
COLLECTOR_COMMAND = r"& 'C:\quayside\tools\inventory.ps1'"

EXPECTED_KEYS = (
    "welcome",
    "connections",
    "inventory",
    "dns",
    "deploy",
    "deployments",
    "settings",
)
UNBUILT_KEYS = ("deploy", "deployments", "settings")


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
def window(qtbot: object, controller: AppController) -> MainWindow:
    """
    The shell, registered with qtbot so it is torn down with the test that made it.

    TAGS: gui-tests, fixtures
    """
    built = MainWindow(controller)
    qtbot.addWidget(built)
    return built


@pytest.fixture
def themed(qapp: QApplication) -> Iterator[QApplication]:
    """
    Apply the dark theme to the shared application and put it back afterwards.

    The QApplication is session-scoped, so a test that themed it and walked away would be
    changing the appearance of every widget test that ran after it.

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


# --------------------------------------------------------------------------------------
# The shell
# --------------------------------------------------------------------------------------


def test_the_window_registers_every_pipeline_stage(window: MainWindow) -> None:
    """
    Every stage appears in the nav and the stack, in pipeline order.

    TAGS: gui-tests, navigation, layout
    """
    assert window.page_keys == EXPECTED_KEYS
    assert window.nav.count() == len(EXPECTED_KEYS)
    assert window.stack.count() == len(EXPECTED_KEYS)
    assert window.current_page_key == "welcome"
    assert [spec.key for spec in PAGE_SPECS] == list(EXPECTED_KEYS)


def test_the_nav_switches_the_stack(window: MainWindow) -> None:
    """
    Selecting a nav row shows the matching page, and every row maps to its own index.

    TAGS: gui-tests, navigation
    """
    for row, key in enumerate(window.page_keys):
        window.nav.setCurrentRow(row)
        assert window.stack.currentIndex() == row
        assert window.current_page_key == key
        assert window.stack.currentWidget() is window.page(key)


def test_select_page_answers_for_an_unknown_key(window: MainWindow) -> None:
    """
    `select_page` moves the stack for a known key and reports False for anything else.

    TAGS: gui-tests, navigation, defensive
    """
    assert window.select_page("settings") is True
    assert window.current_page_key == "settings"

    assert window.select_page("nonexistent") is False
    assert window.current_page_key == "settings"


def test_the_header_follows_the_selected_page(window: MainWindow) -> None:
    """
    The header title and summary track the nav rather than being set once at construction.

    TAGS: gui-tests, navigation, presentation
    """
    title = window.findChild(QLabel, "pageTitle")
    summary = window.findChild(QLabel, "pageSummary")
    assert title is not None and summary is not None

    window.select_page("inventory")
    spec = window.spec_for("inventory")
    assert spec is not None
    assert title.text() == spec.title
    assert summary.text() == spec.summary


def test_unbuilt_stages_show_a_placeholder_that_says_what_will_live_there(
    window: MainWindow,
) -> None:
    """
    Deploy, Deployments and Settings are real pages that describe what they will contain.

    TAGS: gui-tests, navigation, presentation
    """
    for key in UNBUILT_KEYS:
        page = window.page(key)
        assert isinstance(page, PlaceholderPage), f"{key} should be a placeholder for now"
        assert "not built yet" in page.note.lower()
        assert len(page.spec.detail) > 60, f"{key} does not say what will live there"


def test_a_broken_page_target_degrades_to_a_placeholder(controller: AppController,
                                                        qtbot: object) -> None:
    """
    A page whose module cannot be imported costs a placeholder, not a window that will not open.

    TAGS: gui-tests, navigation, defensive, error-handling
    """
    spec = PageSpec(
        key="ghost",
        title="Ghost",
        summary="A stage whose page does not exist.",
        detail="Nothing is here.",
        target="quayside.ui.pages_that_do_not_exist:GhostPage",
    )
    built = MainWindow(controller, specs=(spec,))
    qtbot.addWidget(built)

    page = built.page("ghost")
    assert isinstance(page, PlaceholderPage)
    assert "pages_that_do_not_exist" in page.note


# --------------------------------------------------------------------------------------
# Batched output
# --------------------------------------------------------------------------------------


def test_the_log_pane_is_updated_once_per_batch(qtbot: object) -> None:
    """
    Five hundred lines reach the widget as one update, not five hundred.

    This is the whole reason the bus exists: `appendPlainText` per line means a relayout, a
    repaint and a scrollbar recalculation per line, and the interface stops answering the mouse
    during exactly the deployment an operator is watching most closely.

    TAGS: gui-tests, aggregation, performance
    """
    bus = LogBus(interval_ms=10)
    pane = LogPane()
    qtbot.addWidget(pane)
    bus.batch.connect(pane.append_batch)

    for index in range(500):
        bus.append(f"line {index}")

    # Nothing has reached the widget yet: the flush is on a timer, and no event loop has run.
    assert pane.batch_count == 0
    assert bus.pending_count == 500

    with qtbot.waitSignal(bus.batch, timeout=2000):
        pass

    assert bus.flush_count == 1
    assert pane.batch_count == 1
    assert pane.line_count == 500
    assert pane.blockCount() == 500
    assert pane.toPlainText().splitlines()[-1] == "line 499"
    bus.stop()


def test_the_log_bus_reports_the_lines_it_had_to_drop(qtbot: object) -> None:
    """
    A buffer that overflows says so in the next batch rather than losing output silently.

    TAGS: gui-tests, aggregation, defensive
    """
    del qtbot
    bus = LogBus(interval_ms=10, capacity=10)
    batches: list[str] = []
    bus.batch.connect(batches.append)

    for index in range(25):
        bus.append(f"line {index}")

    assert bus.dropped_count == 15
    assert bus.flush() is True
    assert len(batches) == 1

    lines = batches[0].splitlines()
    assert "15 earlier line(s) dropped" in lines[0]
    assert lines[1] == "line 15"
    assert lines[-1] == "line 24"
    bus.stop()


def test_the_log_bus_splits_embedded_newlines(qtbot: object) -> None:
    """
    A callback that hands over a paragraph produces one widget block per line.

    TAGS: gui-tests, aggregation
    """
    del qtbot
    bus = LogBus(interval_ms=10)
    batches: list[str] = []
    bus.batch.connect(batches.append)

    bus.append("first\nsecond\nthird")
    assert bus.pending_count == 3
    assert bus.flush() is True
    assert batches == ["first\nsecond\nthird"]
    assert bus.line_count == 3
    bus.stop()


def test_the_log_pane_follows_the_tail_only_when_it_is_already_there(qtbot: object) -> None:
    """
    Output keeps scrolling into view until the operator scrolls back, and then it stops.

    An operator reading the command that failed must not be yanked to the bottom by the next
    line of output.

    TAGS: gui-tests, presentation, ux
    """
    pane = LogPane()
    qtbot.addWidget(pane)
    pane.resize(420, 90)
    pane.show()
    qtbot.waitExposed(pane)

    pane.append_batch("\n".join(f"line {index}" for index in range(200)))
    assert pane.is_at_end()

    pane.verticalScrollBar().setValue(0)
    assert pane.is_at_end() is False
    pane.append_batch("one more line")
    assert pane.verticalScrollBar().value() == 0

    pane.scroll_to_end()
    assert pane.is_at_end()

    pane.clear_log()
    assert pane.batch_count == 0
    assert pane.line_count == 0
    assert pane.toPlainText() == ""


def test_the_controller_routes_worker_progress_into_the_log(
    controller: AppController, qtbot: object
) -> None:
    """
    A page submits a core call and its progress reaches the log with no wiring of its own.

    TAGS: gui-tests, controllers, execution, aggregation
    """
    batches: list[str] = []
    controller.log.batch.connect(batches.append)

    def job(on_progress: Callable[[str], None]) -> str:
        on_progress("collecting inventory")
        return "done"

    signals = controller.submit(job)
    with qtbot.waitSignal(signals.finished, timeout=5000) as blocker:
        pass

    assert blocker.args == ["done"]
    qtbot.waitUntil(
        lambda: any("collecting inventory" in batch for batch in batches), timeout=2000
    )


def test_a_failure_inside_submit_reaches_the_session_and_the_log(
    controller: AppController, qtbot: object
) -> None:
    """
    A worker that raises reports to the page, to the session, and into the log with its traceback.

    TAGS: gui-tests, controllers, error-handling
    """
    batches: list[str] = []
    controller.log.batch.connect(batches.append)

    def job() -> None:
        raise ConfigurationError("the scenario does not exist")

    with qtbot.waitSignal(controller.failed, timeout=5000) as blocker:
        controller.submit(job)

    assert blocker.args[0] == "the scenario does not exist"
    assert controller.status == "the scenario does not exist"
    qtbot.waitUntil(lambda: any("Traceback" in batch for batch in batches), timeout=2000)


def test_the_window_shows_output_the_controller_logs(
    window: MainWindow, controller: AppController, qtbot: object
) -> None:
    """
    The controller's log bus is wired to the shell's pane without the page doing anything.

    TAGS: gui-tests, controllers, aggregation
    """
    controller.log.append("preflight: 18 checks, 0 failures")
    with qtbot.waitSignal(controller.log.batch, timeout=2000):
        pass
    assert "preflight: 18 checks, 0 failures" in window.log_pane.toPlainText()


# --------------------------------------------------------------------------------------
# Workers
# --------------------------------------------------------------------------------------


def test_a_worker_reports_progress_then_its_result(qtbot: object) -> None:
    """
    A core call runs on a pool thread and reports through signals, not through a return value.

    TAGS: gui-tests, controllers, execution
    """
    pool = WorkerPool()
    seen: list[str] = []

    def job(count: int, on_progress: Callable[[str], None]) -> int:
        for index in range(count):
            on_progress(f"step {index}")
        return count * 2

    worker = FnWorker(job, 3)
    assert worker.progress_keyword == "on_progress"
    worker.signals.progress.connect(seen.append)

    with qtbot.waitSignal(worker.signals.finished, timeout=5000) as blocker:
        pool.start(worker)

    assert blocker.args == [6]
    assert seen == ["step 0", "step 1", "step 2"]
    qtbot.waitUntil(lambda: pool.active_count == 0, timeout=5000)


def test_a_failing_worker_reports_a_message_and_the_exception(qtbot: object) -> None:
    """
    An exception on a pool thread arrives as `failed`, never as a call that simply never returns.

    TAGS: gui-tests, controllers, error-handling
    """
    pool = WorkerPool()

    def job() -> None:
        raise ConfigurationError("no server profile was supplied")

    worker = FnWorker(job)
    with qtbot.waitSignal(worker.signals.failed, timeout=5000) as blocker:
        pool.start(worker)

    message, exc = blocker.args
    assert message == "no server profile was supplied"
    assert isinstance(exc, ConfigurationError)
    qtbot.waitUntil(lambda: pool.active_count == 0, timeout=5000)


def test_the_progress_keyword_is_detected_or_left_alone() -> None:
    """
    Both spellings core uses are recognised, and a callable declaring neither gets nothing.

    TAGS: gui-tests, controllers, detection
    """

    def with_progress(on_progress: Callable[[str], None]) -> None:
        del on_progress

    def with_line(on_line: Callable[[str], None]) -> None:
        del on_line

    def with_neither(value: int) -> int:
        return value

    assert progress_keyword_for(with_progress) == "on_progress"
    assert progress_keyword_for(with_line) == "on_line"
    assert progress_keyword_for(with_neither) is None


# --------------------------------------------------------------------------------------
# The simulated seam
# --------------------------------------------------------------------------------------


def test_simulated_mode_opens_a_channel_onto_the_nine_site_estate(
    controller: AppController,
) -> None:
    """
    `--simulated` produces a working transport, and the inventory it answers is the real estate.

    Every screenshot and every widget test rides this path, so if it breaks, the interface has
    no way to be developed or reviewed without a production server.

    TAGS: gui-tests, controllers, scenario, transport
    """
    transport = controller.open_transport()
    assert controller.is_connected
    assert transport.name == "simulated"

    result = transport.run_ps(COLLECTOR_COMMAND)
    assert result.ok, result.stderr

    snapshot = parse_inventory(json.loads(result.stdout))
    assert len(snapshot.sites) == 9
    assert snapshot.site("alpha-example.com") is not None
    assert controller.describe_target() == "Simulated estate - crowded"
    assert "site" in controller.scenario_summary().lower()


def test_simulated_mode_needs_no_credentials(controller: AppController) -> None:
    """
    The profile the demo shows holds no secret and asks the credential store for nothing.

    TAGS: gui-tests, scenario, credentials, security
    """
    profile = controller.simulated_profile()
    assert profile.use_stored_credential is False
    assert profile.ssh_key_path is None
    assert "crowded" in profile.display_name


def test_closing_the_transport_is_safe_to_repeat(controller: AppController) -> None:
    """
    Closing twice, or closing when nothing is open, changes nothing and raises nothing.

    TAGS: gui-tests, controllers, transport, defensive
    """
    controller.open_transport()
    controller.close_transport()
    controller.close_transport()
    assert controller.is_connected is False
    assert controller.transport is None


def test_build_shell_produces_a_connected_simulated_session(qtbot: object) -> None:
    """
    The bootstrap wires a controller and a window that are already looking at the estate.

    TAGS: gui-tests, entry-point, scenario
    """
    built, shell = build_shell(AppOptions(simulated=True, log_interval_ms=10))
    qtbot.addWidget(shell)

    assert built.is_connected
    # The title names the scenario, says it is simulated, and ends with the application name.
    # Asserted by meaning rather than exact wording, so rephrasing it is not a test change.
    title = shell.windowTitle()
    assert "crowded" in title
    assert "simulated" in title.casefold()
    assert title.endswith("quayside")
    assert built.options.simulated is True
    built.shutdown()


def test_create_application_reuses_the_running_instance(qapp: QApplication) -> None:
    """
    A second QApplication in one process is a hard error in Qt; the bootstrap never causes one.

    TAGS: gui-tests, entry-point, defensive
    """
    assert create_application() is qapp


# --------------------------------------------------------------------------------------
# Theme
# --------------------------------------------------------------------------------------


def test_the_stylesheet_is_fully_resolved_from_the_palette() -> None:
    """
    Every token in the stylesheet template is substituted, and the colours come from the palette.

    TAGS: gui-tests, design, contrast
    """
    sheet = stylesheet()
    assert "$" not in sheet
    assert DARK.background in sheet
    assert DARK.accent in sheet
    assert "QListWidget#navList" in sheet


def test_severity_colours_are_distinct_and_fall_back_to_body_text() -> None:
    """
    PASS, WARN and FAIL are three different colours, and an unknown verdict still renders.

    A stale URL ACL is a WARN and a live port conflict is a FAIL. Two shades of the same red
    would erase a distinction the safety model depends on.

    TAGS: gui-tests, design, accessibility, safety
    """
    verdicts = {severity_color(name) for name in ("pass", "warn", "fail")}
    assert len(verdicts) == 3
    assert severity_color("FAIL") == DARK.fail
    assert severity_color("something-else") == DARK.text


def test_the_shell_renders_offscreen(
    window: MainWindow, themed: QApplication, qtbot: object, artifacts_dir: Path
) -> None:
    """
    Capture the themed shell so a human can review the layout without running the application.

    TAGS: gui-tests, screenshots, artifacts, visual-review
    """
    del themed
    window.select_page("connections")
    window.controller.log.append("Simulated estate 'crowded': nine sites, one of them stopped.")
    window.controller.log.flush()

    window.resize(1180, 780)
    window.show()
    qtbot.waitExposed(window)

    captured = qtbot.screenshot(window)
    destination = artifacts_dir / "shell" / "main_window.png"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(captured, destination)

    assert destination.stat().st_size > 0
    assert isinstance(window.centralWidget(), QWidget)
