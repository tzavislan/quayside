"""
The launch screen: start a project, continue the last one, or open one of the saved ones.

The first thing the application shows, and the only stage that is reachable before a project is
open. Everything after it — inventory, DNS, the deploy wizard, the ownership registry — is about
*a particular site on a particular server*, and a pipeline entered without one would have every
page inventing its own answer to which.

Three decisions here are deliberate.

**The empty case is an invitation, not an error.** A first run has no saved projects, and that is
the expected state rather than a fault. The list is replaced by a sentence describing what "New
project" will do, in ordinary text rather than in warning colour, because an empty panel styled
like a failure teaches a new operator that the tool is already broken.

**A disabled control always says why.** "Continue" with nothing to continue to is not greyed out
in silence; the reason sits beside it, and it distinguishes "nothing has been saved yet" from
"something is saved and could not be read" — which call for opposite next actions.

**Deletion is confirmed, and the confirmation says what survives.** Removing a project discards
this machine's record of how to redeploy a site. The site itself, its application pool and every
release it has deployed are untouched, and the wording says so — `deletion_warning` composes it,
so it is testable without opening a modal.

The guided setup flow is resolved by name at click time, the way the shell resolves a page, so
this screen works before that flow exists and says what it looked for when it is missing.

TAGS: gui, pyside6, layout, project, deployment, navigation, ux
LINKS:
- src/quayside/controllers/project_controller.py — every action on this page goes through it
- src/quayside/controllers/app_controller.py — the session services and the open-project state
- src/quayside/ui/main_window.py — registers this as the first stage and gates the rest on it
- src/quayside/core/models/project_profile.py — DeploymentProfile, the shape each row describes
- src/quayside/ui/pages/README.md — the page contract this implements
"""

from __future__ import annotations

import importlib
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.app_controller import AppController
from quayside.controllers.project_controller import (
    EMPTY_INVITATION,
    ProjectController,
    deletion_warning,
)
from quayside.core.models import DeploymentProfile

__all__ = ["SETUP_PAGE_TARGET", "WelcomePage", "resolve_setup_page"]

# The guided flow "New project" hands off to, as a `module:attribute` string. Resolved at click
# time rather than imported at module scope, so this screen opens whether or not that flow exists.
SETUP_PAGE_TARGET = "quayside.ui.pages.setup:SetupPage"

SETUP_MISSING_NOTE = (
    "The guided setup flow is not built yet, so there is nothing to hand off to. Until it lands, "
    "a project can be created by hand: save a server on the Connections page, then write a "
    "project file into the projects folder shown below."
)

LEAD_TEXT = (
    "quayside deploys a Next.js site onto a Windows Server that is already hosting other "
    "people's businesses. A project records everything needed to redeploy one site - the server, "
    "the local build, the site and pool names, the deploy root and the bindings - so the second "
    "deployment asks nothing the first one already answered."
)


def resolve_setup_page() -> tuple[Any | None, str]:
    """
    Resolve the guided setup flow, returning either its class or the reason there is none.

    The same treatment `main_window.load_page` gives a stage: an import failure is shown rather
    than raised, and "the flow does not exist yet" is told apart from "it exists and is broken" by
    the name on the `ModuleNotFoundError`. Collapsing the two would report a setup page whose own
    dependency is missing as unwritten, and send the next reader looking for a file already there.

    TAGS: gui, navigation, defensive, error-handling
    """
    module_name, _, attribute = SETUP_PAGE_TARGET.partition(":")
    try:
        module = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        missing = exc.name or ""
        if missing == module_name or module_name.startswith(f"{missing}."):
            return None, SETUP_MISSING_NOTE
        return None, f"{SETUP_PAGE_TARGET} could not be imported: {exc}"
    except Exception as exc:
        return None, f"{SETUP_PAGE_TARGET} could not be imported: {exc}"

    factory = getattr(module, attribute, None)
    if factory is None:
        return None, f"{SETUP_MISSING_NOTE} (expected {SETUP_PAGE_TARGET})"
    return factory, ""


class WelcomePage(QWidget):
    """
    Start, continue, or open — and the saved-project list the last two work from.

    Constructed with the session's `AppController`. A `ProjectController` is built for it unless
    one is supplied, which is how a test drives the page against a temporary project directory
    instead of the developer's own. `confirm` is injectable for the same reason: a widget test
    must be able to exercise deletion without opening a modal.

    TAGS: gui, pyside6, layout, project, deployment
    LINKS:
    - src/quayside/ui/main_window.py — registers this page as the first stage
    """

    # Emitted when the operator asks for a new project and the guided flow is available to show.
    # Not emitted when it is missing: the reason goes into this page's own notice instead, so the
    # shell is never asked to display a stage that cannot be built.
    new_project_requested = Signal()

    def __init__(
        self,
        controller: AppController,
        projects: ProjectController | None = None,
        confirm: Callable[[str], bool] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("welcomePage")
        self._app = controller
        self._projects = (
            projects if projects is not None else ProjectController(controller, parent=self)
        )
        self._confirm = confirm if confirm is not None else self._confirm_with_dialog

        self._notice = QLabel()
        self._reason = QLabel()
        self._empty = QLabel()
        self._project_list = QListWidget()
        self._buttons: dict[str, QPushButton] = {}

        self._build_layout()
        self._connect_signals()
        self._load()

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        Assemble the lead paragraph, the two start actions, and the saved-project panel.

        TAGS: gui, layout
        """
        lead = QLabel(LEAD_TEXT)
        lead.setObjectName("welcomeLead")
        lead.setWordWrap(True)
        lead.setMaximumWidth(720)

        self._notice.setObjectName("noticeLabel")
        self._notice.setWordWrap(True)
        self._notice.setProperty("muted", "true")

        outer = QVBoxLayout(self)
        outer.setContentsMargins(28, 24, 28, 24)
        outer.setSpacing(14)
        outer.addWidget(lead)
        outer.addWidget(self._build_start_panel())
        outer.addWidget(self._notice)
        outer.addWidget(self._build_projects_panel(), 1)

    def _build_start_panel(self) -> QFrame:
        """
        The two ways in: a new project, or the one that was open last.

        The reason line under the buttons is part of the panel rather than a tooltip. A tooltip on
        a disabled control is not reliably reachable, and the whole point is that an operator who
        cannot continue is told why without having to go looking.

        TAGS: gui, layout, ux, project
        """
        new = self._button("new", "New project", self._on_new)
        new.setProperty("primary", "true")
        new.setToolTip("Walks through the server, the site, the deploy root and the bindings.")

        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(new)
        row.addWidget(self._button("continue", "Continue", self._on_continue))
        row.addStretch(1)

        self._reason.setObjectName("continueReason")
        self._reason.setWordWrap(True)
        self._reason.setMaximumWidth(720)
        self._reason.setProperty("muted", "true")

        layout = QVBoxLayout()
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)
        layout.addLayout(row)
        layout.addWidget(self._reason)

        panel = QFrame()
        panel.setObjectName("startPanel")
        panel.setProperty("panel", "true")
        panel.setLayout(layout)
        return panel

    def _build_projects_panel(self) -> QFrame:
        """
        The saved-project list, its empty-state invitation, and the two row actions.

        TAGS: gui, layout, project, presentation
        """
        heading = QLabel("Saved projects")
        heading.setProperty("muted", "true")

        self._project_list.setObjectName("projectList")
        self._project_list.setAlternatingRowColors(True)
        self._project_list.setWordWrap(True)

        self._empty.setObjectName("emptyLabel")
        self._empty.setWordWrap(True)
        self._empty.setMaximumWidth(720)
        self._empty.setAlignment(Qt.AlignmentFlag.AlignTop)
        self._empty.setProperty("muted", "true")

        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addWidget(self._button("open", "Open", self._on_open))
        actions.addWidget(self._button("delete", "Remove", self._on_delete))
        actions.addStretch(1)

        layout = QVBoxLayout()
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(10)
        layout.addWidget(heading)
        layout.addWidget(self._project_list, 1)
        layout.addWidget(self._empty, 1)
        layout.addLayout(actions)

        panel = QFrame()
        panel.setObjectName("projectsPanel")
        panel.setProperty("panel", "true")
        panel.setLayout(layout)
        return panel

    def _button(self, key: str, text: str, slot: Callable[[], None]) -> QPushButton:
        """
        Build one action button, register it by key, and wire it to its slot.

        Registration is what lets the whole action row be enabled or disabled from one place,
        rather than from a list a later button forgets to join.

        TAGS: gui, layout, factory
        """
        button = QPushButton(text)
        button.setObjectName(f"{key}Button")
        button.clicked.connect(slot)
        self._buttons[key] = button
        return button

    def _connect_signals(self) -> None:
        """
        Wire the list, the project controller, and the session's open-project state.

        TAGS: gui, controllers, project
        """
        self._project_list.currentRowChanged.connect(self._on_row_changed)
        self._project_list.itemDoubleClicked.connect(self._on_row_activated)
        self._projects.projects_changed.connect(self._on_projects_changed)
        self._projects.failed.connect(self._on_failed)
        self._app.project_opened.connect(self._on_project_opened)
        self._app.project_closed.connect(self._on_project_closed)

    def _load(self) -> None:
        """
        Populate the list at construction and describe whatever the session already has open.

        TAGS: gui, project, scenario
        """
        self._projects.load_projects()
        open_project = self._app.project
        if open_project is not None:
            self._on_project_opened(open_project)

    # ----------------------------------------------------------------------------------
    # What a test or a caller reaches for
    # ----------------------------------------------------------------------------------

    @property
    def projects(self) -> ProjectController:
        """
        The controller every action on this page goes through.

        TAGS: gui, controllers, project
        """
        return self._projects

    @property
    def project_list(self) -> QListWidget:
        """
        The saved-project list.

        TAGS: gui, project
        """
        return self._project_list

    @property
    def rows(self) -> list[str]:
        """
        The list rows as text, in order, for a test that cannot look at a widget.

        TAGS: gui, presentation, summary
        """
        return [self._project_list.item(row).text() for row in range(self._project_list.count())]

    @property
    def notice(self) -> str:
        """
        The message currently shown between the start panel and the list.

        TAGS: gui, presentation
        """
        return self._notice.text()

    @property
    def continue_reason(self) -> str:
        """
        The text shown beside "Continue", empty when the button is available.

        TAGS: gui, presentation, ux
        """
        return self._reason.text()

    @property
    def empty_message(self) -> str:
        """
        The invitation shown in place of the list when nothing is saved.

        TAGS: gui, presentation, ux
        """
        return self._empty.text()

    def button(self, key: str) -> QPushButton:
        """
        One action button by key: new, continue, open, delete.

        TAGS: gui, lookup
        """
        return self._buttons[key]

    def selected_project(self) -> DeploymentProfile | None:
        """
        The project under the cursor in the list, or None when nothing is selected.

        TAGS: gui, project, lookup
        """
        item = self._project_list.currentItem()
        if item is None:
            return None
        return self._projects.project(str(item.data(Qt.ItemDataRole.UserRole)))

    # ----------------------------------------------------------------------------------
    # Actions
    # ----------------------------------------------------------------------------------

    def start_new_project(self) -> bool:
        """
        Ask the shell for the guided flow, or say why there is none, reporting which happened.

        The method behind the button rather than the button itself, so the fallback path can be
        exercised without a click and without a modal.

        TAGS: gui, project, navigation, error-handling
        """
        factory, reason = resolve_setup_page()
        if factory is None:
            self._notice.setText(reason)
            return False
        self._notice.setText("")
        self.new_project_requested.emit()
        return True

    def open_selected(self) -> DeploymentProfile | None:
        """
        Open the project under the cursor, or explain that nothing is selected.

        TAGS: gui, project, deployment
        """
        selected = self.selected_project()
        if selected is None:
            self._notice.setText("Choose a project in the list first.")
            return None
        return self._projects.open_project(selected.id)

    def delete_selected(self) -> bool:
        """
        Remove the selected project once the confirmation has been agreed to.

        The confirmation text comes from the controller so it cannot drift: it names the project,
        and it says that the site, its pool and its releases on the server are left alone.

        TAGS: gui, project, safety, ux
        """
        selected = self.selected_project()
        if selected is None:
            self._notice.setText("Choose a project in the list first.")
            return False
        if not self._confirm(deletion_warning(selected)):
            return False
        removed = self._projects.delete_project(selected.id)
        if removed:
            self._notice.setText(f"Removed the saved project '{selected.display_name}'.")
        return removed

    def _confirm_with_dialog(self, message: str) -> bool:
        """
        Ask the operator to agree to a removal, defaulting to the answer that changes nothing.

        TAGS: gui, ux, safety
        """
        buttons = QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        answer = QMessageBox.question(
            self, "Remove saved project", message, buttons, QMessageBox.StandardButton.No
        )
        return answer == QMessageBox.StandardButton.Yes

    def _on_new(self) -> None:
        """
        Button slot for "New project".

        TAGS: gui, project
        """
        self.start_new_project()

    def _on_continue(self) -> None:
        """
        Button slot for "Continue".

        TAGS: gui, project
        """
        self._projects.continue_project()

    def _on_open(self) -> None:
        """
        Button slot for "Open".

        TAGS: gui, project
        """
        self.open_selected()

    def _on_delete(self) -> None:
        """
        Button slot for "Remove".

        TAGS: gui, project
        """
        self.delete_selected()

    def _on_row_activated(self, item: QListWidgetItem) -> None:
        """
        Double-clicking a row opens it, which is what the gesture means everywhere else.

        TAGS: gui, project, ux
        """
        del item
        self.open_selected()

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _on_projects_changed(self, projects: object) -> None:
        """
        Repopulate the list, then put the empty state and the two actions back in step with it.

        The id rides on each row rather than the index, because the list is rebuilt whenever a
        project is opened — the ordering is by recency, so the row an operator just clicked is
        very often not the row it was.

        TAGS: gui, project, presentation, layout
        """
        loaded = tuple(projects) if isinstance(projects, (list, tuple)) else ()
        open_project = self._app.project

        self._project_list.blockSignals(True)
        self._project_list.clear()
        for profile in loaded:
            item = QListWidgetItem(self._projects.describe(profile))
            item.setData(Qt.ItemDataRole.UserRole, profile.id)
            item.setToolTip(f"{profile.display_name}\n{profile.project_root}")
            if open_project is not None and open_project.id == profile.id:
                font = item.font()
                font.setBold(True)
                item.setFont(font)
            self._project_list.addItem(item)
        self._project_list.blockSignals(False)

        if loaded:
            self._project_list.setCurrentRow(0)
        self._apply_empty_state(bool(loaded))
        self._refresh_actions()

    def _apply_empty_state(self, has_projects: bool) -> None:
        """
        Show the list when there is something in it, and the right explanation when there is not.

        The two empty cases are not the same and must not read the same. Nothing saved is a first
        run and gets the invitation; a directory that could not be read is a fault, and the panel
        carries the refusal verbatim because that message names the file to go and look at.

        TAGS: gui, presentation, ux, error-handling
        """
        if has_projects:
            self._empty.setText("")
        elif self._projects.load_error:
            self._empty.setText(self._projects.load_error)
        else:
            self._empty.setText(
                f"{EMPTY_INVITATION}\n\nProjects are kept in {self._projects.store.root}."
            )
        self._empty.setVisible(not has_projects)
        self._project_list.setVisible(has_projects)

    def _refresh_actions(self) -> None:
        """
        Enable each action against what is actually available, and state the reason when it is not.

        TAGS: gui, ux, project, presentation
        """
        target = self._projects.continue_target
        reason = self._projects.continue_reason
        self._buttons["continue"].setEnabled(target is not None)
        self._buttons["continue"].setText(
            f"Continue - {target.display_name}" if target is not None else "Continue"
        )
        self._reason.setText(reason)
        self._reason.setVisible(bool(reason))

        selected = self.selected_project()
        self._buttons["open"].setEnabled(selected is not None)
        removable = selected is not None and self._projects.is_saved(selected)
        self._buttons["delete"].setEnabled(removable)

    def _on_row_changed(self, row: int) -> None:
        """
        Keep the row actions in step with the selection.

        TAGS: gui, project
        """
        del row
        self._refresh_actions()

    def _on_project_opened(self, profile: object) -> None:
        """
        Say which project the session is now working on.

        TAGS: gui, project, presentation
        """
        if isinstance(profile, DeploymentProfile):
            self._notice.setText(
                f"Working on '{profile.display_name}' - the remaining stages are now available."
            )

    def _on_project_closed(self) -> None:
        """
        Say that no project is open, which is also why the rest of the nav is locked again.

        TAGS: gui, project, presentation
        """
        self._notice.setText("No project is open. Choose one below, or start a new one.")

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Show a controller failure in the notice line rather than in a modal.

        TAGS: gui, error-handling, presentation
        """
        del exc
        self._notice.setText(message)
