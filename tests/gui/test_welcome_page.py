"""
The launch screen: the empty invitation, continuing, opening, removing, and the nav it unlocks.

Every test here runs offscreen with the project directory in a `tmp_path` and the server profile
file beside it, so neither the developer's saved projects nor their saved targets are touched. No
test opens a modal: the delete confirmation is injected as a callable, and the guided-setup
handoff is exercised through the method behind the button.

The two behaviours worth failing loudly on are the ones a first-time operator meets. An empty list
must read as an invitation rather than as a fault, and a disabled "Continue" must always carry the
reason it is disabled.

TAGS: gui-tests, pyside6, offscreen, project, deployment, navigation, screenshots
LINKS:
- src/quayside/ui/pages/welcome_page.py — the page under test
- src/quayside/controllers/project_controller.py — the controller every action goes through
- src/quayside/core/config/deployments.py — the project directory, redirected into tmp_path here
- src/quayside/ui/main_window.py — the shell whose nav this page unlocks
- tests/gui/README.md — the conventions this module follows
"""

from __future__ import annotations

import os
import shutil
import sys
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QWidget

from quayside.controllers.app_controller import (
    SIMULATED_PROJECT_ID,
    AppController,
    AppOptions,
)
from quayside.controllers.project_controller import (
    EMPTY_INVITATION,
    NOTHING_TO_CONTINUE,
    UNREADABLE_TO_CONTINUE,
    ProjectController,
    deletion_warning,
)
from quayside.core.config import ProfileStore
from quayside.core.config.deployments import DeploymentProfileStore
from quayside.core.models import DeploymentProfile, ServerProfile
from quayside.ui.main_window import LOCKED_NOTE, PAGE_SPECS, SETUP_SPEC, MainWindow, PageSpec
from quayside.ui.pages.welcome_page import (
    SETUP_PAGE_TARGET,
    WelcomePage,
    resolve_setup_page,
)
from quayside.ui.theme import apply_theme

pytestmark = pytest.mark.gui

# The offscreen platform builds its font database from QT_QPA_FONTDIR and from nothing else, and on
# Windows that variable is unset, so a screenshot renders every glyph as an empty box. Set at module
# scope because Qt builds the database once, during the first QApplication construction — and
# repeated here rather than shared, so this module's artifact is legible however the suite is run.
_SYSTEM_FONT_DIR = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
if _SYSTEM_FONT_DIR.is_dir():
    os.environ.setdefault("QT_QPA_FONTDIR", str(_SYSTEM_FONT_DIR))

MOMENT = datetime(2026, 8, 15, 9, 30, tzinfo=timezone.utc)


class Confirmation:
    """
    A stand-in for the delete confirmation, so removal is testable without a modal.

    TAGS: gui-tests, test-infrastructure, ux
    """

    def __init__(self, answer: bool) -> None:
        self.answer = answer
        self.asked: list[str] = []

    def __call__(self, message: str) -> bool:
        """
        Record the question and give the prepared answer.

        TAGS: gui-tests, ux
        """
        self.asked.append(message)
        return self.answer


def make_profile(project_id: str, **overrides: object) -> DeploymentProfile:
    """
    A valid deployment profile, with any field replaced by a keyword argument.

    TAGS: gui-tests, fixtures, project
    """
    fields: dict[str, object] = {
        "id": project_id,
        "display_name": project_id.replace("-", " ").title(),
        "server_profile_id": "web-01",
        "project_root": Path(r"C:\dev") / project_id,
        "site_name": project_id,
        "app_pool_name": project_id,
        "deploy_root": Path(r"C:\sites") / project_id,
    }
    fields.update(overrides)
    return DeploymentProfile(**fields)  # type: ignore[arg-type]


@pytest.fixture
def controller(qtbot: object) -> Iterator[AppController]:
    """
    A live-mode controller: no transport is opened, and no project is open to begin with.

    TAGS: gui-tests, fixtures, controllers
    """
    del qtbot  # requested so a QApplication exists before any QObject is constructed
    built = AppController(AppOptions(log_interval_ms=10))
    yield built
    built.shutdown()


@pytest.fixture
def store(tmp_path: Path) -> DeploymentProfileStore:
    """
    A project directory that exists only for this test.

    TAGS: gui-tests, fixtures, filesystem
    """
    return DeploymentProfileStore(tmp_path / "projects")


@pytest.fixture
def servers(tmp_path: Path) -> ProfileStore:
    """
    A server profile file that exists only for this test.

    TAGS: gui-tests, fixtures, server-profile
    """
    return ProfileStore(tmp_path / "profiles.json")


@pytest.fixture
def projects(
    controller: AppController, store: DeploymentProfileStore, servers: ProfileStore
) -> ProjectController:
    """
    A project controller over the temporary stores.

    TAGS: gui-tests, fixtures, project
    """
    return ProjectController(controller, store=store, servers=servers)


@pytest.fixture
def confirm() -> Confirmation:
    """
    A confirmation that agrees, unless a test sets `answer` to False.

    TAGS: gui-tests, fixtures, ux
    """
    return Confirmation(True)


@pytest.fixture
def page(
    qtbot: object, controller: AppController, projects: ProjectController, confirm: Confirmation
) -> WelcomePage:
    """
    The launch screen, registered with qtbot so it is torn down with the test that made it.

    TAGS: gui-tests, fixtures
    """
    built = WelcomePage(controller, projects=projects, confirm=confirm)
    qtbot.addWidget(built)
    return built


# --------------------------------------------------------------------------------------
# The empty case
# --------------------------------------------------------------------------------------


def test_a_first_run_reads_as_an_invitation_rather_than_an_error(page: WelcomePage) -> None:
    """
    Nothing saved shows the invitation and the folder projects will be kept in, not a warning.

    TAGS: gui-tests, project, ux, presentation
    """
    assert page.rows == []
    assert page.project_list.isVisible() is False
    assert EMPTY_INVITATION.splitlines()[0] in page.empty_message
    assert str(page.projects.store.root) in page.empty_message
    assert "error" not in page.empty_message.lower()
    assert "fail" not in page.empty_message.lower()


def test_continue_is_disabled_with_the_reason_beside_it(page: WelcomePage) -> None:
    """
    A greyed-out control with no explanation is exactly what this screen must not do.

    TAGS: gui-tests, project, ux, accessibility
    """
    assert page.button("continue").isEnabled() is False
    assert page.continue_reason == NOTHING_TO_CONTINUE
    assert page.button("open").isEnabled() is False
    assert page.button("delete").isEnabled() is False


def test_a_directory_that_cannot_be_read_says_so_instead_of_looking_empty(
    page: WelcomePage, store: DeploymentProfileStore
) -> None:
    """
    A refused document is reported with its path, and told apart from "nothing saved yet".

    The two are opposite situations. One asks the operator to create a project; the other asks
    them to go and look at a file, and it names which.

    TAGS: gui-tests, project, error-handling, ux
    """
    store.root.mkdir(parents=True, exist_ok=True)
    (store.root / "acme-www.json").write_text("{not json", encoding="utf-8")

    page.projects.load_projects()

    assert page.continue_reason == UNREADABLE_TO_CONTINUE
    assert "acme-www.json" in page.empty_message
    assert "acme-www.json" in page.notice


# --------------------------------------------------------------------------------------
# The list
# --------------------------------------------------------------------------------------


def test_each_row_names_the_site_the_server_and_when_it_last_deployed(
    page: WelcomePage, store: DeploymentProfileStore, servers: ProfileStore
) -> None:
    """
    The three facts that tell two saved projects apart when their display names do not.

    TAGS: gui-tests, project, presentation, summary
    """
    servers.save(
        (
            ServerProfile(
                id="web-01",
                display_name="web-01 (production)",
                host="web-01.example.com",
                username="deploy",
            ),
        )
    )
    store.save(make_profile("acme-www", last_deployed_at=MOMENT))
    page.projects.load_projects()

    assert len(page.rows) == 1
    row = page.rows[0]
    assert "acme-www" in row
    assert "web-01 (production)" in row
    assert "deployed 2026-08-15" in row


def test_a_project_whose_server_is_gone_says_so(
    page: WelcomePage, store: DeploymentProfileStore
) -> None:
    """
    A project outliving its server profile must not show a bare id that looks like a target.

    TAGS: gui-tests, project, server-profile, presentation
    """
    store.save(make_profile("acme-www"))
    page.projects.load_projects()
    assert "no saved server" in page.rows[0]


def test_a_project_whose_source_folder_moved_is_flagged(
    page: WelcomePage, store: DeploymentProfileStore, tmp_path: Path
) -> None:
    """
    The most common way a redeploy fails is visible before anything is opened.

    TAGS: gui-tests, project, filesystem, ux
    """
    present = tmp_path / "checkout"
    present.mkdir()
    store.save(make_profile("acme-www", project_root=present))
    store.save(make_profile("beta-shop", project_root=tmp_path / "gone"))
    page.projects.load_projects()

    rows = {row.split(" ")[0]: row for row in page.rows}
    assert "source folder missing" in rows["beta-shop"]
    assert "source folder missing" not in rows["acme-www"]


def test_the_list_is_ordered_with_the_most_recently_opened_first(
    page: WelcomePage, store: DeploymentProfileStore
) -> None:
    """
    The row "Continue" would reopen is the one at the top.

    TAGS: gui-tests, project, timestamp
    """
    store.save(make_profile("acme-www", last_opened_at=MOMENT))
    store.save(make_profile("beta-shop", last_opened_at=MOMENT + timedelta(days=1)))
    page.projects.load_projects()

    assert page.rows[0].startswith("beta-shop")
    target = page.projects.continue_target
    assert target is not None and target.id == "beta-shop"
    assert "Beta Shop" in page.button("continue").text()


# --------------------------------------------------------------------------------------
# Opening
# --------------------------------------------------------------------------------------


def test_continue_reopens_the_last_project_and_stamps_it(
    page: WelcomePage, controller: AppController, store: DeploymentProfileStore, qtbot: object
) -> None:
    """
    The session gets the project, the stamp is written, and the screen says what is open.

    TAGS: gui-tests, project, deployment, timestamp
    """
    store.save(make_profile("acme-www", last_opened_at=MOMENT))
    page.projects.load_projects()

    with qtbot.waitSignal(controller.project_opened, timeout=2000) as blocker:
        page.button("continue").click()

    opened = blocker.args[0]
    assert isinstance(opened, DeploymentProfile)
    assert opened.id == "acme-www"
    assert controller.project is not None and controller.project.id == "acme-www"
    assert controller.has_project is True

    stored = store.get("acme-www")
    assert stored is not None and stored.last_opened_at is not None
    assert stored.last_opened_at > MOMENT
    assert "Acme Www" in page.notice


def test_opening_the_selected_row_works_from_the_button(
    page: WelcomePage, controller: AppController, store: DeploymentProfileStore
) -> None:
    """
    "Open" acts on the row under the cursor rather than on the most recent one.

    TAGS: gui-tests, project, deployment
    """
    store.save(make_profile("acme-www", last_opened_at=MOMENT))
    store.save(make_profile("beta-shop", last_opened_at=MOMENT + timedelta(days=1)))
    page.projects.load_projects()

    page.project_list.setCurrentRow(1)
    selected = page.selected_project()
    assert selected is not None and selected.id == "acme-www"

    page.open_selected()
    assert controller.project is not None and controller.project.id == "acme-www"


def test_opening_with_nothing_selected_asks_for_a_selection(page: WelcomePage) -> None:
    """
    A no-op button press explains itself rather than doing nothing visible.

    TAGS: gui-tests, project, ux
    """
    assert page.open_selected() is None
    assert "Choose a project" in page.notice


def test_opening_a_second_project_replaces_the_first(
    page: WelcomePage, controller: AppController, store: DeploymentProfileStore
) -> None:
    """
    There is one deploy stage, so there is one open project.

    TAGS: gui-tests, project, deployment, invariant
    """
    store.save(make_profile("acme-www"))
    store.save(make_profile("beta-shop"))
    page.projects.load_projects()

    page.projects.open_project("acme-www")
    page.projects.open_project("beta-shop")
    assert controller.project is not None and controller.project.id == "beta-shop"


# --------------------------------------------------------------------------------------
# Removing
# --------------------------------------------------------------------------------------


def test_removal_is_confirmed_and_the_confirmation_says_what_survives(
    page: WelcomePage, store: DeploymentProfileStore, confirm: Confirmation
) -> None:
    """
    "Delete" beside a production site name reads worse than what it does, so the wording says so.

    TAGS: gui-tests, project, safety, ux
    """
    profile = store.save(make_profile("acme-www"))
    page.projects.load_projects()
    page.project_list.setCurrentRow(0)

    assert page.delete_selected() is True
    assert page.rows == []
    assert store.get("acme-www") is None

    asked = confirm.asked[0]
    assert asked == deletion_warning(profile)
    assert "acme-www" in asked
    assert "left exactly as they are" in asked


def test_refusing_the_confirmation_removes_nothing(
    page: WelcomePage, store: DeploymentProfileStore, confirm: Confirmation
) -> None:
    """
    The default answer changes nothing, and answering no keeps the project.

    TAGS: gui-tests, project, safety
    """
    confirm.answer = False
    store.save(make_profile("acme-www"))
    page.projects.load_projects()
    page.project_list.setCurrentRow(0)

    assert page.delete_selected() is False
    assert store.get("acme-www") is not None
    assert len(page.rows) == 1


def test_removing_the_open_project_closes_it_on_the_session(
    page: WelcomePage, controller: AppController, store: DeploymentProfileStore, qtbot: object
) -> None:
    """
    The session must not go on offering to deploy a project whose record was just discarded.

    TAGS: gui-tests, project, deployment, safety
    """
    store.save(make_profile("acme-www"))
    page.projects.load_projects()
    page.projects.open_project("acme-www")
    page.project_list.setCurrentRow(0)

    with qtbot.waitSignal(controller.project_closed, timeout=2000):
        page.delete_selected()

    assert controller.project is None
    assert controller.has_project is False
    assert "Removed the saved project" in page.notice

    # Closing a project on its own — no removal to report — still says the session has none.
    controller.open_project(make_profile("beta-shop"))
    controller.close_project()
    assert "No project is open" in page.notice


# --------------------------------------------------------------------------------------
# The handoff to the guided flow
# --------------------------------------------------------------------------------------


def test_new_project_says_what_it_looked_for_when_the_flow_is_missing(page: WelcomePage) -> None:
    """
    The launch screen still works before the setup flow exists, and explains rather than crashing.

    TAGS: gui-tests, navigation, defensive, ux
    """
    if resolve_setup_page()[0] is not None:
        pytest.skip(f"{SETUP_PAGE_TARGET} exists in this build")

    emitted: list[object] = []
    page.new_project_requested.connect(lambda: emitted.append(True))

    assert page.start_new_project() is False
    assert emitted == []
    assert "not built yet" in page.notice


def test_new_project_hands_off_once_the_flow_is_present(
    page: WelcomePage, monkeypatch: pytest.MonkeyPatch, qtbot: object
) -> None:
    """
    With the flow importable, the page asks the shell for it rather than building it itself.

    TAGS: gui-tests, navigation, project
    """
    module_name, _, attribute = SETUP_PAGE_TARGET.partition(":")
    stand_in = ModuleType(module_name)
    setattr(stand_in, attribute, SimpleNamespace)
    monkeypatch.setitem(sys.modules, module_name, stand_in)

    with qtbot.waitSignal(page.new_project_requested, timeout=2000):
        assert page.start_new_project() is True
    assert page.notice == ""


def test_a_flow_whose_own_import_fails_is_told_apart_from_one_that_is_unwritten(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    A missing dependency inside the setup page must not be reported as an unwritten page.

    TAGS: gui-tests, navigation, defensive, error-handling
    """
    module_name = SETUP_PAGE_TARGET.partition(":")[0]

    def explode(name: str) -> ModuleType:
        raise ModuleNotFoundError("No module named 'somethingelse'", name="somethingelse")

    monkeypatch.setattr("quayside.ui.pages.welcome_page.importlib.import_module", explode)
    factory, reason = resolve_setup_page()

    assert factory is None
    assert "could not be imported" in reason
    assert module_name in reason


# --------------------------------------------------------------------------------------
# The shell around it
# --------------------------------------------------------------------------------------


def test_the_site_stages_are_locked_until_a_project_is_open(
    controller: AppController, qtbot: object
) -> None:
    """
    Deploy and Deployments cannot be clicked with no project, and each says what would unlock it.

    Driven through stub specs rather than the real page set, so the gate is under test and not
    whichever pages happen to be implemented.

    TAGS: gui-tests, navigation, project, ux
    """
    specs = (
        PageSpec(key="home", title="Home", summary="Start here.", detail="d",
                 requires_project=False),
        PageSpec(key="deploy", title="Deploy", summary="Plan and apply.", detail="d"),
    )
    window = MainWindow(controller, specs=specs)
    qtbot.addWidget(window)

    gated = window.nav.item(1)
    assert bool(gated.flags() & Qt.ItemFlag.ItemIsEnabled) is False
    assert gated.toolTip() == LOCKED_NOTE
    assert bool(window.nav.item(0).flags() & Qt.ItemFlag.ItemIsEnabled) is True

    controller.open_project(make_profile("acme-www"))
    assert bool(gated.flags() & Qt.ItemFlag.ItemIsEnabled) is True
    assert gated.toolTip() == "Plan and apply."

    controller.close_project()
    assert bool(gated.flags() & Qt.ItemFlag.ItemIsEnabled) is False


def test_closing_a_project_leaves_a_stage_that_just_locked(
    controller: AppController, qtbot: object
) -> None:
    """
    An operator standing on Deploy when the project closes is returned to the launch screen.

    TAGS: gui-tests, navigation, project, defensive
    """
    specs = (
        PageSpec(key="home", title="Home", summary="Start here.", detail="d",
                 requires_project=False),
        PageSpec(key="deploy", title="Deploy", summary="Plan and apply.", detail="d"),
    )
    window = MainWindow(controller, specs=specs)
    qtbot.addWidget(window)

    controller.open_project(make_profile("acme-www"))
    assert window.select_page("deploy") is True

    controller.close_project()
    assert window.current_page_key == "home"


def test_the_shell_shows_the_setup_flow_outside_the_nav(
    controller: AppController, qtbot: object
) -> None:
    """
    The guided flow is a place entered from the launch screen, not a stage to navigate back to.

    TAGS: gui-tests, navigation, project
    """
    specs = (
        PageSpec(key="home", title="Home", summary="Start here.", detail="d",
                 requires_project=False),
    )
    window = MainWindow(controller, specs=specs)
    qtbot.addWidget(window)

    assert SETUP_SPEC.key not in window.page_keys
    page = window.show_setup()

    assert window.showing_setup is True
    assert window.stack.currentWidget() is page
    assert window.nav.currentRow() == -1

    controller.open_project(make_profile("acme-www"))
    assert window.showing_setup is False
    assert window.current_page_key == "home"


def test_the_launch_screen_is_the_first_stage_and_needs_no_project() -> None:
    """
    The nav starts on Welcome, and the machine-level stages stay reachable without a project.

    TAGS: gui-tests, navigation, project
    """
    by_key = {spec.key: spec for spec in PAGE_SPECS}
    assert PAGE_SPECS[0].key == "welcome"
    assert [key for key, spec in by_key.items() if spec.requires_project] == [
        "deploy",
        "deployments",
    ]


def test_a_simulated_session_opens_with_the_modelled_project(qtbot: object) -> None:
    """
    `--simulated` comes up with a project already open, so every stage is reachable in a demo.

    TAGS: gui-tests, scenario, project, navigation
    """
    built = AppController(AppOptions(simulated=True, log_interval_ms=10))
    try:
        assert built.has_project is True
        assert built.project is not None and built.project.id == SIMULATED_PROJECT_ID

        window = MainWindow(built)
        qtbot.addWidget(window)
        deploy_row = window.page_keys.index("deploy")
        assert bool(window.nav.item(deploy_row).flags() & Qt.ItemFlag.ItemIsEnabled) is True

        page = window.page("welcome")
        assert isinstance(page, WelcomePage)
        assert any(SIMULATED_PROJECT_ID in row or "quayside-demo" in row for row in page.rows)
        assert page.button("continue").isEnabled() is True
    finally:
        built.shutdown()


def test_the_modelled_project_cannot_be_removed(
    qtbot: object, tmp_path: Path
) -> None:
    """
    There is no file behind it, and saying so is more use than reporting a failure to delete one.

    TAGS: gui-tests, scenario, project, defensive
    """
    built = AppController(AppOptions(simulated=True, log_interval_ms=10))
    try:
        projects = ProjectController(
            built,
            store=DeploymentProfileStore(tmp_path / "projects"),
            servers=ProfileStore(tmp_path / "profiles.json"),
        )
        page = WelcomePage(built, projects=projects, confirm=Confirmation(True))
        qtbot.addWidget(page)

        page.project_list.setCurrentRow(0)
        selected = page.selected_project()
        assert selected is not None and selected.id == SIMULATED_PROJECT_ID
        assert page.button("delete").isEnabled() is False
        assert projects.delete_project(SIMULATED_PROJECT_ID) is False
        assert "modelled rather than saved" in page.notice
    finally:
        built.shutdown()


# --------------------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------------------


def test_the_launch_screen_renders_offscreen(
    qapp: QApplication,
    qtbot: object,
    controller: AppController,
    projects: ProjectController,
    store: DeploymentProfileStore,
    artifacts_dir: Path,
) -> None:
    """
    Capture the empty state and the populated one, so a human can review both without running it.

    The QApplication is session-scoped, so the theme is put back afterwards; a test that themed
    it and walked away would change the appearance of every widget test that ran after it.

    TAGS: gui-tests, screenshots, artifacts, visual-review, design
    """
    style, palette = qapp.style().objectName(), qapp.palette()
    sheet, font = qapp.styleSheet(), qapp.font()
    apply_theme(qapp)
    try:
        page = WelcomePage(controller, projects=projects, confirm=Confirmation(False))
        qtbot.addWidget(page)
        page.resize(940, 620)
        page.show()
        qtbot.waitExposed(page)

        destination = artifacts_dir / "welcome" / "launch_screen_empty.png"
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(qtbot.screenshot(page), destination)
        assert destination.stat().st_size > 0

        store.save(make_profile("acme-www", last_deployed_at=MOMENT))
        store.save(make_profile("beta-shop", last_opened_at=MOMENT + timedelta(days=2)))
        projects.load_projects()
        qtbot.waitUntil(lambda: len(page.rows) == 2, timeout=2000)

        populated = artifacts_dir / "welcome" / "launch_screen.png"
        shutil.copyfile(qtbot.screenshot(page), populated)
        assert populated.stat().st_size > 0
        assert isinstance(page, QWidget)
    finally:
        qapp.setStyle(style)
        qapp.setPalette(palette)
        qapp.setStyleSheet(sheet)
        qapp.setFont(font)
