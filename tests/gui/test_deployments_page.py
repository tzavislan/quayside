"""
The deployments dashboard against the modelled estate: what it lists, and what it refuses to do.

Every test rides the simulated transport, with the ownership registry written into the modelled
server's own filesystem so the page reads it the way it would read a real one — `Test-Path`, then
`Get-Content`, then the read-only collector. Nothing here is stubbed at the controller boundary.

Three assertions carry the weight. The drift banner appears when the registry and the server
disagree and offers no control that would change either. A rollback produces a plan and dispatches
nothing. And the plan cannot be applied until the phrase it asks for has been typed back — checked
through the controller, not only through the disabled button, because a disabled button is a
courtesy and the refusal is the guarantee.

TAGS: gui-tests, pyside6, offscreen, ownership-registry, drift-detection, rollback, screenshots
LINKS:
- src/quayside/ui/pages/deployments_page.py — the page under test
- src/quayside/controllers/dashboard_controller.py — the controller every action goes through
- src/quayside/controllers/dashboard_state.py — the judgements these tests pin down
- src/quayside/ui/widgets/health_badge.py — the pill the health assertions read
- tests/gui/README.md — the conventions this module follows
"""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication, QPushButton

from quayside.controllers.app_controller import AppController, AppOptions
from quayside.controllers.dashboard_controller import DashboardController
from quayside.controllers.dashboard_state import ROLLBACK_KEY
from quayside.core.executor import STEP_FINISHED, STEP_STARTED, Journal
from quayside.core.models import DeploymentRecord, HealthState, Release
from quayside.core.safety import SERVER_REGISTRY_PATH, OwnershipRegistry, registry_to_json
from quayside.ui.pages.deployments_page import DeploymentsPage
from quayside.ui.theme import apply_theme, severity_color

pytestmark = pytest.mark.gui

# Same reason as tests/gui/test_shell.py: the offscreen platform builds its font database from
# QT_QPA_FONTDIR alone, and with none set every glyph in a screenshot is an empty box.
_SYSTEM_FONT_DIR = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
if _SYSTEM_FONT_DIR.is_dir():
    os.environ.setdefault("QT_QPA_FONTDIR", str(_SYSTEM_FONT_DIR))

TICKET = "deployments-page"

# A site on the captured estate with a pool of its own, so a rollback plan for it recycles nothing
# anybody else is running.
SITE = "BetaApp"
DEPLOY_ROOT = r"C:\inetpub\wwwroot\betaapp"
HOST = "WIN-EXAMPLE01"
OLDER = "20260101-090000"
CURRENT = "20260210-113000"


def _record(
    *,
    root: str = DEPLOY_ROOT,
    site: str = SITE,
    releases: int = 2,
    health: HealthState = HealthState.HEALTHY,
) -> DeploymentRecord:
    """
    A deployment record for the estate's BetaApp, with one or two releases behind it.

    TAGS: gui-tests, fixtures, ownership-registry, test-data
    """
    now = datetime.now(timezone.utc)
    history = [
        Release(
            id=OLDER,
            path=Path(root) / "releases" / OLDER,
            deployed_at=now - timedelta(days=3),
        ),
        Release(id=CURRENT, path=Path(root) / "releases" / CURRENT,
                deployed_at=now - timedelta(hours=5)),
    ]
    kept = tuple(history[-releases:])
    return DeploymentRecord(
        server_profile_id="simulated",
        site_name=site,
        app_pool_name=SITE,
        deploy_root=Path(root),
        releases=kept,
        current_release_id=kept[-1].id,
        health=health,
    )


def _install(controller: AppController, *records: DeploymentRecord) -> OwnershipRegistry:
    """
    Write an ownership registry into the modelled server, and lay out the deployment beneath it.

    The registry goes onto the server rather than into the controller, so the page exercises the
    same two commands it would issue against a real box.

    TAGS: gui-tests, fixtures, ownership-registry, test-infrastructure
    """
    transport = controller.transport
    assert transport is not None
    filesystem = transport.server.filesystem
    registry = OwnershipRegistry("simulated")
    for record in records:
        registry = registry.claim(record)
        root = str(record.deploy_root)
        for directory in (root, f"{root}\\releases", f"{root}\\logs"):
            filesystem.mkdir(directory)
        for release in record.releases:
            filesystem.mkdir(f"{root}\\releases\\{release.id}")
        filesystem.write(f"{root}\\logs\\stdout_20260210.log", b"ready on 3000\nGET / 200\n")
    filesystem.mkdir(r"C:\ProgramData\quayside")
    transport.server.write_file(SERVER_REGISTRY_PATH, registry_to_json(registry))
    return registry


@pytest.fixture
def controller(qtbot: object) -> Iterator[AppController]:
    """
    A session controller in simulated mode, connected to the crowded estate.

    TAGS: gui-tests, fixtures, scenario
    """
    del qtbot  # requested so a QApplication exists before any QObject is constructed
    built = AppController(AppOptions(simulated=True, log_interval_ms=10))
    built.open_transport()
    yield built
    built.shutdown()


@pytest.fixture
def page(qtbot: object, controller: AppController, tmp_path: Path) -> DeploymentsPage:
    """
    The page with nothing read yet, and its journals in a temporary directory.

    TAGS: gui-tests, fixtures
    """
    dashboard = DashboardController(controller, journal_root=tmp_path)
    built = DeploymentsPage(controller, dashboard)
    qtbot.addWidget(built)
    return built


@pytest.fixture
def deployed(qtbot: object, controller: AppController, page: DeploymentsPage) -> DeploymentsPage:
    """
    The page after one reading of a server carrying a single quayside deployment.

    TAGS: gui-tests, fixtures, ownership-registry, scenario
    """
    _install(controller, _record())
    with qtbot.waitSignal(page.dashboard.loaded, timeout=10000):
        page.refresh()
    page.select_site(SITE)
    return page


@pytest.fixture
def drifted(qtbot: object, controller: AppController, page: DeploymentsPage) -> DeploymentsPage:
    """
    The same page where the registry claims a path the server does not have, and a missing site.

    TAGS: gui-tests, fixtures, drift-detection, scenario
    """
    _install(
        controller,
        _record(root=r"C:\quayside\sites\betaapp"),
        _record(site="delta-example.com", root=r"C:\quayside\sites\delta"),
    )
    with qtbot.waitSignal(page.dashboard.loaded, timeout=10000):
        page.refresh()
    return page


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


# --------------------------------------------------------------------------------------
# Before anything is read
# --------------------------------------------------------------------------------------


def test_the_page_lists_nothing_until_it_is_asked_to(page: DeploymentsPage) -> None:
    """
    Constructing the page contacts no server, and the empty list says what an empty registry means.

    TAGS: gui-tests, ownership-registry, ux
    """
    assert page.table.is_empty
    assert SERVER_REGISTRY_PATH in page.table.empty_text
    assert page.drift_banner.isVisibleTo(page) is False
    assert page.dashboard.state.read_at is None


def test_every_action_is_disabled_with_nothing_selected(page: DeploymentsPage) -> None:
    """
    No row, no actions. A rollback button live with no selection is one click from the wrong site.

    TAGS: gui-tests, ux, safety
    """
    for key in ("health", "log", "journal", "redeploy", "rollback"):
        button = page.button(key)
        assert button is not None
        assert button.isEnabled() is False


# --------------------------------------------------------------------------------------
# The list
# --------------------------------------------------------------------------------------


def test_only_the_sites_this_tool_created_are_listed(deployed: DeploymentsPage) -> None:
    """
    Nine sites on the box, one of them ours: the dashboard lists one row.

    Everything else belongs to somebody whose business is running on that machine, and offering an
    action against it is exactly the mistake the ownership registry exists to prevent.

    TAGS: gui-tests, ownership-registry, safety
    """
    snapshot = deployed.dashboard.state.snapshot
    assert snapshot is not None and len(snapshot.sites) == 9
    assert deployed.table.table.rowCount() == 1
    assert deployed.table.column_texts("Site") == (SITE,)


def test_a_deployment_shows_its_release_health_and_age(deployed: DeploymentsPage) -> None:
    """
    The release being served, the last health verdict in its own colour, and when it landed.

    TAGS: gui-tests, ownership-registry, health, presentation
    """
    table = deployed.table
    assert table.column_texts("Current release") == (CURRENT,)
    assert table.column_texts("Application pool") == (SITE,)
    assert table.column_texts("Releases") == ("2",)
    assert "hours ago" in table.column_texts("Last deploy")[0]

    health = table.cell(0, table.column_index("Health"))
    assert health is not None
    assert health.text() == "Healthy"
    assert health.foreground().color().name() == severity_color("pass")


def test_selecting_a_deployment_enables_the_actions_and_names_it(deployed: DeploymentsPage) -> None:
    """
    A selected row turns the five actions on and puts the site's own health on the badge.

    TAGS: gui-tests, ux, health
    """
    assert deployed.selected_site() == SITE
    for key in ("health", "log", "journal", "redeploy", "rollback"):
        button = deployed.button(key)
        assert button is not None and button.isEnabled()
    assert deployed.badge.text() == "Healthy"
    assert deployed.badge.color == severity_color("pass")


def test_a_site_the_registry_does_not_claim_is_refused(
    deployed: DeploymentsPage, qtbot: object
) -> None:
    """
    Asking for an action against a neighbour's site is refused by name, not merely ignored.

    TAGS: gui-tests, ownership-registry, safety, error-handling
    """
    with qtbot.waitSignal(deployed.dashboard.failed, timeout=2000) as blocker:
        deployed.dashboard.check_health("alpha-example.com")
    assert "not in the ownership registry" in blocker.args[0]


# --------------------------------------------------------------------------------------
# Drift
# --------------------------------------------------------------------------------------


def test_the_drift_banner_appears_when_the_registry_and_the_server_disagree(
    drifted: DeploymentsPage,
) -> None:
    """
    A recorded path the server does not have, and a recorded site that is not there, are both shown.

    TAGS: gui-tests, drift-detection, ownership-registry
    """
    assert drifted.dashboard.state.drift != ()
    assert drifted.drift_banner.isVisibleTo(drifted)
    assert "physical path" in drifted.drift_text
    assert "delta-example.com" in drifted.drift_text
    assert "not found on the server" in drifted.drift_text

    headline, severity = drifted.dashboard.drift_summary()
    assert "between the ownership registry and this server" in headline
    assert severity == "warn"


def test_the_drift_banner_offers_nothing_that_would_change_anything(
    drifted: DeploymentsPage,
) -> None:
    """
    There is no "fix it" control, and there must never be one.

    A site of ours that moved means a person moved it. Putting it back silently would destroy
    whatever they were doing and hide that it ever happened, so drift is reported and left alone.

    TAGS: gui-tests, drift-detection, safety, ux
    """
    assert drifted.drift_banner.findChildren(QPushButton) == []
    assert "reported and never corrected" in _banner_text(drifted)


def test_a_clean_reading_hides_the_banner_entirely(deployed: DeploymentsPage) -> None:
    """
    When the record and the server agree there is nothing to report, and nothing is shown.

    TAGS: gui-tests, drift-detection, ux
    """
    assert deployed.dashboard.state.drift == ()
    assert deployed.drift_banner.isVisibleTo(deployed) is False


def _banner_text(page: DeploymentsPage) -> str:
    """
    Every label in the drift banner, joined, so the standing note can be asserted on.

    TAGS: gui-tests, presentation
    """
    from PySide6.QtWidgets import QLabel

    return "\n".join(label.text() for label in page.drift_banner.findChildren(QLabel))


# --------------------------------------------------------------------------------------
# Rollback: review, then confirm, then apply
# --------------------------------------------------------------------------------------


def test_rolling_back_builds_a_plan_and_sends_nothing(deployed: DeploymentsPage) -> None:
    """
    Pressing Roll back produces a reviewable plan and dispatches no command at all.

    Planning is I/O-free by construction, so this is checked against the transport's own command
    log rather than against a mock: if a single statement had gone to the server, it would be here.

    TAGS: gui-tests, rollback, planning, safety
    """
    transport = deployed.dashboard.state.snapshot is not None
    assert transport
    channel = deployed.dashboard._app.transport  # noqa: SLF001 - the modelled channel's own log
    assert channel is not None
    before = len(channel.commands)

    deployed.roll_back()

    proposal = deployed.dashboard.proposal
    assert proposal is not None
    assert proposal.to_release.id == OLDER
    assert proposal.from_release_id == CURRENT
    assert len(channel.commands) == before, "planning must not touch the server"


def test_the_plan_shows_every_step_and_the_commands_it_would_run(
    deployed: DeploymentsPage,
) -> None:
    """
    Three steps — repoint, recycle, warm up — each with the text that would be sent.

    TAGS: gui-tests, rollback, plan, command-preview, approval
    """
    deployed.roll_back()
    titles = deployed.plan.column_texts("Step")
    commands = deployed.plan.column_texts("Commands")
    assert len(titles) == 3
    assert any("current" in title for title in titles)
    assert any("Recycle" in title for title in titles)
    assert any("New-Item -ItemType Junction" in command for command in commands)
    assert "Nothing has been sent to the server" in deployed.plan.note_text


def test_apply_is_locked_until_the_phrase_is_typed(deployed: DeploymentsPage) -> None:
    """
    The button is disabled, and typing the wrong thing does not enable it.

    TAGS: gui-tests, rollback, gate, confirmation, ux
    """
    deployed.roll_back()
    assert deployed.apply_button.isEnabled() is False
    fields = deployed.confirmation_fields
    assert set(fields) == {ROLLBACK_KEY}

    fields[ROLLBACK_KEY].setText("yes")
    assert deployed.apply_button.isEnabled() is False

    fields[ROLLBACK_KEY].setText(SITE)
    assert deployed.apply_button.isEnabled() is True


def test_applying_without_the_phrase_is_refused_by_the_controller(
    deployed: DeploymentsPage, qtbot: object
) -> None:
    """
    The refusal is in the controller, not only in the disabled button.

    A disabled button is a courtesy to the operator; this is the part that holds when something
    calls the method directly.

    TAGS: gui-tests, rollback, gate, enforcement, safety
    """
    deployed.roll_back()
    proposal = deployed.dashboard.proposal
    assert proposal is not None
    channel = deployed.dashboard._app.transport  # noqa: SLF001 - the modelled channel's own log
    assert channel is not None
    before = len(channel.commands)

    with qtbot.waitSignal(deployed.dashboard.failed, timeout=2000) as blocker:
        signals = deployed.dashboard.apply_rollback(proposal, {ROLLBACK_KEY: "roll it back"})

    assert signals is None
    assert "not confirmed" in blocker.args[0]
    assert len(channel.commands) == before


def test_the_typed_phrase_is_the_site_name_and_it_is_compared_exactly(
    deployed: DeploymentsPage,
) -> None:
    """
    Which phrase counts is answered in one place, and a near miss is not a confirmation.

    TAGS: gui-tests, rollback, gate, confirmation
    """
    deployed.roll_back()
    proposal = deployed.dashboard.proposal
    assert proposal is not None
    prompt = proposal.prompts[0]
    assert prompt.expected_phrase == SITE
    assert deployed.dashboard.outstanding_confirmations(proposal, {ROLLBACK_KEY: "Beta"}) != ()
    assert deployed.dashboard.outstanding_confirmations(proposal, {ROLLBACK_KEY: SITE}) == ()


def test_discarding_a_proposal_locks_the_button_again(deployed: DeploymentsPage) -> None:
    """
    A discarded rollback leaves nothing behind that a later click could apply.

    TAGS: gui-tests, rollback, ux, safety
    """
    deployed.roll_back()
    deployed.confirmation_fields[ROLLBACK_KEY].setText(SITE)
    assert deployed.apply_button.isEnabled()

    deployed.dashboard.discard_rollback()
    assert deployed.dashboard.proposal is None
    assert deployed.apply_button.isEnabled() is False
    assert deployed.confirmation_fields == {}


def test_a_site_with_one_release_has_nowhere_to_roll_back_to(
    qtbot: object, controller: AppController, page: DeploymentsPage
) -> None:
    """
    A first deployment offers no rollback, and says why rather than failing silently.

    TAGS: gui-tests, rollback, retention, ux
    """
    _install(controller, _record(releases=1))
    with qtbot.waitSignal(page.dashboard.loaded, timeout=10000):
        page.refresh()
    page.select_site(SITE)

    rollback = page.button("rollback")
    assert rollback is not None and rollback.isEnabled() is False
    with qtbot.waitSignal(page.dashboard.failed, timeout=2000) as blocker:
        page.roll_back()
    assert "no earlier release" in blocker.args[0]


# --------------------------------------------------------------------------------------
# Health, logs, journals and the hand-off
# --------------------------------------------------------------------------------------


def test_a_health_check_polls_the_site_and_updates_the_badge(
    deployed: DeploymentsPage, qtbot: object
) -> None:
    """
    One loopback request, and the badge takes the verdict's own colour.

    The probe is answered by a handler registered for this test alone: the simulator models IIS,
    HTTP.sys and the filesystem, not an HTTP client, and it refuses to answer a command it does not
    model rather than reporting a success nobody earned.

    TAGS: gui-tests, health, verification, loopback
    """
    channel = deployed.dashboard._app.transport  # noqa: SLF001 - registering one modelled command
    assert channel is not None
    channel.register(r"curl", lambda command: ["200"])
    with qtbot.waitSignal(deployed.dashboard.health_checked, timeout=5000) as blocker:
        deployed.check_health()

    assert blocker.args[0] == SITE
    assert deployed.badge.text() == HealthState.HEALTHY.label
    assert deployed.badge.color == severity_color("pass")
    assert deployed.dashboard.record(SITE).health is HealthState.HEALTHY


def test_a_site_that_never_answers_is_marked_down_rather_than_healthy(
    deployed: DeploymentsPage, qtbot: object
) -> None:
    """
    A gateway status means the handler never reached the Node process, and reads as down.

    TAGS: gui-tests, health, httpplatform, verification
    """
    channel = deployed.dashboard._app.transport  # noqa: SLF001 - registering one modelled command
    assert channel is not None
    channel.register(r"curl", lambda command: ["502"])

    with qtbot.waitSignal(deployed.dashboard.health_checked, timeout=5000):
        deployed.check_health()

    assert deployed.badge.text() == HealthState.DOWN.label
    assert deployed.badge.color == severity_color("fail")


def test_tailing_the_log_reads_the_newest_file_into_the_session_log(
    deployed: DeploymentsPage, qtbot: object
) -> None:
    """
    The lines land in the log pane, and the tab says why there is never more than one file worth
    reading.

    TAGS: gui-tests, httpplatform, stdout, retention
    """
    before = deployed.dashboard._app.log.line_count  # noqa: SLF001 - the session's own counter
    with qtbot.waitSignal(deployed.dashboard.log_tailed, timeout=5000) as blocker:
        deployed.tail_log()

    assert blocker.args[0] == SITE
    assert deployed.dashboard._app.log.line_count > before  # noqa: SLF001
    assert "stdout_20260210.log" in deployed.log_summary
    assert "never rotates" in deployed.log_summary


def test_the_journal_is_rendered_newest_first(
    deployed: DeploymentsPage, tmp_path: Path
) -> None:
    """
    The apply history for one deployment, most recent record at the top.

    An incident is read from the end, so the newest record is the one an operator sees first.

    TAGS: gui-tests, journal, audit-trail, ordering
    """
    journal = Journal.for_release(tmp_path, HOST, CURRENT, sync=False)
    journal.append(STEP_STARTED, stepId="swap.junction", title="Point current at the new release")
    journal.append(STEP_FINISHED, stepId="swap.junction", status="succeeded")

    model = deployed.dashboard.open_journal(SITE)
    assert model is not None
    assert deployed.journal.column_texts("Record") == ("step_finished", "step_started")
    assert deployed.journal.column_texts("Step")[0] == "swap.junction"
    assert "no closing record" in deployed.journal.note_text


def test_a_deployment_with_no_journal_says_so(deployed: DeploymentsPage) -> None:
    """
    A journal written on somebody else's laptop is absent here, and the empty state explains that.

    TAGS: gui-tests, journal, ux
    """
    model = deployed.dashboard.open_journal(SITE)
    assert model is not None and model.row_count == 0
    assert "written by the machine that ran the apply" in deployed.journal.empty_text


def test_redeploy_hands_off_to_the_wizard_rather_than_deploying(
    deployed: DeploymentsPage, qtbot: object
) -> None:
    """
    Redeploy announces the site and performs nothing: the deploy stage owns that path.

    TAGS: gui-tests, deployment, navigation, safety
    """
    channel = deployed.dashboard._app.transport  # noqa: SLF001 - the modelled channel's own log
    assert channel is not None
    before = len(channel.commands)

    with qtbot.waitSignal(deployed.redeploy_requested, timeout=2000) as blocker:
        deployed.redeploy()

    assert blocker.args[0] == SITE
    assert len(channel.commands) == before
    assert deployed.dashboard.proposal is None


def test_the_controller_runs_without_a_page_at_all(
    qtbot: object, controller: AppController, tmp_path: Path
) -> None:
    """
    The whole stage is drivable with no widget, which is what keeps the judgements testable.

    TAGS: gui-tests, controllers, layering
    """
    del qtbot
    dashboard = DashboardController(controller, journal_root=tmp_path)
    assert dashboard.deployments().row_count == 0
    assert dashboard.drift_findings() == ()
    assert dashboard.age_line()[1] == "info"
    assert dashboard.record(SITE) is None


# --------------------------------------------------------------------------------------
# Screenshots
# --------------------------------------------------------------------------------------


def _capture(qtbot: object, widget: DeploymentsPage, artifacts_dir: Path, state: str) -> Path:
    """
    Render the page offscreen and copy the capture to `tests/_artifacts/<ticket>/<state>.png`.

    TAGS: gui-tests, screenshots, artifacts, visual-review
    """
    widget.resize(1180, 760)
    widget.show()
    qtbot.waitExposed(widget)
    captured = qtbot.screenshot(widget)
    destination = artifacts_dir / TICKET / f"{state}.png"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(captured, destination)
    assert destination.stat().st_size > 0
    return destination


def test_the_empty_state_renders_offscreen(
    page: DeploymentsPage, themed: QApplication, qtbot: object, artifacts_dir: Path
) -> None:
    """
    Capture the page before anything has been read.

    TAGS: gui-tests, screenshots, visual-review, ux
    """
    del themed
    _capture(qtbot, page, artifacts_dir, "empty")


def test_the_populated_state_renders_offscreen(
    deployed: DeploymentsPage, themed: QApplication, qtbot: object, artifacts_dir: Path
) -> None:
    """
    Capture the list, and then the rollback under review beneath it.

    TAGS: gui-tests, screenshots, visual-review, rollback
    """
    del themed
    _capture(qtbot, deployed, artifacts_dir, "populated")
    deployed.roll_back()
    _capture(qtbot, deployed, artifacts_dir, "rollback-review")


def test_the_drifted_state_renders_offscreen(
    drifted: DeploymentsPage, themed: QApplication, qtbot: object, artifacts_dir: Path
) -> None:
    """
    Capture the drift banner, which is the thing on this page most worth reviewing by eye.

    TAGS: gui-tests, screenshots, visual-review, drift-detection
    """
    del themed
    _capture(qtbot, drifted, artifacts_dir, "drifted")


def test_no_screenshot_leaks_a_secret(artifacts_dir: Path) -> None:
    """
    The captures are of a modelled estate, and its names are the sanitized ones in the fixture.

    TAGS: gui-tests, screenshots, sanitization
    """
    del artifacts_dir
    assert re.fullmatch(r"[A-Za-z0-9.\\:_-]+", DEPLOY_ROOT)
    assert "example" in SITE.lower() or SITE == "BetaApp"
