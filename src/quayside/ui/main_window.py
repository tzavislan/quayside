"""
The application shell: a left-hand nav, a stack of pages, and the log everything writes to.

The window owns no deployment logic. It builds the five pipeline stages, keeps the nav and the
stack in step, and wires the controller's signals to the two places that display them — the
status bar and the log pane. Anything that decides whether a deployment is safe belongs behind
the controller, not in a widget.

Pages are resolved by name at construction time rather than imported at module scope, and a stage
whose page is not built yet gets a placeholder that says what will live there. A nav entry that
opens nothing is worse than one that explains itself: the operator learns the shape of the tool
from the nav, and a missing entry teaches them the stage does not exist.

The log pane sits below the stack in a splitter rather than in a dock. A dock can be closed, and
an operator who has closed the log during a deployment they are watching has hidden the only
evidence of what the tool is doing.

TAGS: gui, pyside6, layout, navigation, controllers
LINKS:
- src/quayside/controllers/app_controller.py — the services every page is handed
- src/quayside/ui/widgets/log_pane.py — the output view at the bottom of the shell
- src/quayside/ui/theme.py — the object names the stylesheet targets
- src/quayside/app.py — constructs this window and shows it
- src/quayside/ui/README.md — the page contract this module resolves against
"""

from __future__ import annotations

import importlib
import inspect
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QSplitter,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.app_controller import AppController
from quayside.ui.widgets.log_pane import LogPane

__all__ = [
    "NAV_WIDTH_PX",
    "PAGE_SPECS",
    "MainWindow",
    "PageSpec",
    "PlaceholderPage",
    "construct_page",
    "load_page",
]

NAV_WIDTH_PX = 208


@dataclass(frozen=True)
class PageSpec:
    """
    One entry in the nav: what it is called, what it is for, and where its widget comes from.

    `target` is a `module:attribute` string rather than a class, so this module imports no page
    and a page that does not exist yet costs a placeholder instead of an ImportError at startup.
    An empty `target` means the stage is planned and has no implementation to look for.

    TAGS: gui, navigation, configuration, value-object
    """

    key: str
    title: str
    summary: str
    detail: str
    target: str = ""


# The pipeline, in the order an operator walks it. Connections and Inventory resolve to real
# pages; the remaining three describe themselves until their pages exist.
PAGE_SPECS: tuple[PageSpec, ...] = (
    PageSpec(
        key="connections",
        title="Connections",
        summary="Choose a target server and open a channel to it.",
        detail=(
            "Saved profiles, the transport each one uses, and the probe that decides whether "
            "SSH or WinRM answers. Passwords come from Windows Credential Manager and SSH keys "
            "are referenced by path; neither is ever written into a profile."
        ),
        target="quayside.ui.pages:ConnectionsPage",
    ),
    PageSpec(
        key="inventory",
        title="Inventory",
        summary="Read the server's own account of itself, and change nothing.",
        detail=(
            "Sites, application pools, bindings, certificates, and the union of the four port "
            "sources. The collector is strictly read-only, so this page can be opened against a "
            "production server that is hosting other people's businesses."
        ),
        target="quayside.ui.pages:InventoryPage",
    ),
    PageSpec(
        key="deploy",
        title="Deploy",
        summary="Build a plan, review every step, and apply it.",
        detail=(
            "This stage will hold the deployment request, the preflight report from the "
            "eighteen checks, the ordered plan with the exact command each step will run, and "
            "the typed confirmation any gated step requires before it may proceed."
        ),
    ),
    PageSpec(
        key="deployments",
        title="Deployments",
        summary="What this tool has put on the server, and how to take it back off.",
        detail=(
            "This stage will hold the ownership registry: every site, pool, directory and "
            "binding quayside created, the releases retained for each one, the journal of every "
            "mutation, and the rollback that replays it in reverse."
        ),
    ),
    PageSpec(
        key="settings",
        title="Settings",
        summary="Paths, retention, and the defaults a deployment starts from.",
        detail=(
            "This stage will hold the journal and profile locations, how many releases to "
            "retain, connection timeouts, and the log verbosity. Nothing here changes anything "
            "on a server."
        ),
    ),
)

PLANNED_NOTE = "Not built yet - this stage is planned and its page has no implementation."


class PlaceholderPage(QWidget):
    """
    Stands in for a page that does not exist yet, and states plainly what will.

    It is a real page with real text rather than an empty widget, because the nav is how an
    operator learns what the tool does. A blank panel says the tool is broken; this says the
    stage is planned and describes what it will contain.

    TAGS: gui, navigation, presentation, layout
    """

    def __init__(self, spec: PageSpec, note: str = PLANNED_NOTE, parent: QWidget | None = None
                 ) -> None:
        super().__init__(parent)
        self.setObjectName(f"placeholder_{spec.key}")
        self.spec = spec
        self.note = note

        title = QLabel(spec.title)
        title.setObjectName("pageTitle")
        summary = QLabel(spec.summary)
        summary.setObjectName("pageSummary")
        detail = QLabel(spec.detail)
        detail.setWordWrap(True)
        detail.setMaximumWidth(620)
        status = QLabel(note)
        status.setWordWrap(True)
        status.setProperty("muted", "true")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 26, 28, 26)
        layout.setSpacing(12)
        layout.addWidget(title)
        layout.addWidget(summary)
        layout.addSpacing(6)
        layout.addWidget(detail)
        layout.addWidget(status)
        layout.addStretch(1)


def construct_page(factory: Any, controller: AppController) -> QWidget:
    """
    Build a page, handing it the controller when its constructor accepts one.

    The contract is `Page(controller)`, and the inspection exists for the page that genuinely
    needs nothing — a static help panel, say — rather than as an invitation to vary. A class with
    a parameter named `controller` gets it by keyword; otherwise the first positional parameter
    receives it; a constructor taking nothing is called with nothing.

    TAGS: gui, navigation, factory, defensive
    """
    try:
        signature = inspect.signature(factory)
    except (TypeError, ValueError):
        return factory(controller)

    parameters = list(signature.parameters.values())
    if any(parameter.name == "controller" for parameter in parameters):
        return factory(controller=controller)

    positional = [
        parameter
        for parameter in parameters
        if parameter.kind
        in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.VAR_POSITIONAL,
        )
    ]
    return factory(controller) if positional else factory()


def load_page(spec: PageSpec, controller: AppController) -> QWidget:
    """
    Resolve one page, falling back to a placeholder that explains why it could not be built.

    Failures are shown rather than raised. A half-written page must not stop the window from
    opening — the other four stages still work — and burying the reason would turn a visible
    defect into a mysterious one, so the placeholder carries the error text.

    "The page does not exist yet" and "the page exists and is broken" are told apart by the name
    on the `ModuleNotFoundError`. Collapsing them would report a page whose own import is missing
    a dependency as unwritten, and send the next reader looking for a file that is already there.

    TAGS: gui, navigation, defensive, error-handling
    """
    if not spec.target:
        return PlaceholderPage(spec)

    module_name, _, attribute = spec.target.partition(":")
    try:
        module = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        missing = exc.name or ""
        if missing == module_name or module_name.startswith(f"{missing}."):
            return PlaceholderPage(spec, f"{PLANNED_NOTE} (expected {spec.target})")
        return PlaceholderPage(spec, f"{spec.target} could not be imported: {exc}")
    except Exception as exc:
        return PlaceholderPage(spec, f"{spec.target} could not be imported: {exc}")

    factory = getattr(module, attribute, None)
    if factory is None:
        return PlaceholderPage(spec, f"{PLANNED_NOTE} (expected {spec.target})")

    try:
        return construct_page(factory, controller)
    except Exception as exc:
        return PlaceholderPage(spec, f"{spec.target} could not be constructed: {exc}")


class MainWindow(QMainWindow):
    """
    The shell: nav on the left, the current stage in the middle, the log along the bottom.

    Construct it with an `AppController` and, optionally, a different set of page specs — which
    is how a test drives the nav without depending on which pages happen to be implemented.

    TAGS: gui, pyside6, layout, navigation
    LINKS:
    - src/quayside/controllers/app_controller.py — the signals this window connects to
    """

    def __init__(
        self,
        controller: AppController,
        specs: Sequence[PageSpec] = PAGE_SPECS,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._controller = controller
        self._specs = tuple(specs)
        self._pages: dict[str, QWidget] = {}

        self.setObjectName("mainWindow")
        self.setWindowTitle(f"quayside - {controller.options.mode_label}")
        self.resize(1180, 780)

        self._nav = QListWidget()
        self._stack = QStackedWidget()
        self._log_pane = LogPane()
        self._title_label = QLabel()
        self._summary_label = QLabel()
        self._target_label = QLabel()

        self._build_layout()
        self._build_pages()
        self._connect_signals()

        if self._specs:
            self._nav.setCurrentRow(0)
        self.statusBar().showMessage(controller.status or "Ready.")

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        Assemble the shell: nav, header, page stack, log pane, status bar.

        TAGS: gui, layout
        """
        self._nav.setObjectName("navList")
        self._nav.setFixedWidth(NAV_WIDTH_PX)
        self._nav.setFrameShape(QFrame.Shape.NoFrame)
        self._nav.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        self._title_label.setObjectName("pageTitle")
        self._summary_label.setObjectName("pageSummary")
        self._target_label.setObjectName("targetLabel")
        self._target_label.setText(self._controller.describe_target())

        heading = QVBoxLayout()
        heading.setContentsMargins(0, 0, 0, 0)
        heading.setSpacing(2)
        heading.addWidget(self._title_label)
        heading.addWidget(self._summary_label)

        header = QFrame()
        header.setObjectName("headerBar")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(24, 14, 24, 14)
        header_layout.addLayout(heading)
        header_layout.addStretch(1)
        header_layout.addWidget(self._target_label, 0, Qt.AlignmentFlag.AlignVCenter)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setObjectName("shellSplitter")
        splitter.addWidget(self._stack)
        splitter.addWidget(self._log_pane)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 0)
        # The log must not be collapsible: an operator who dragged it shut mid-deployment would
        # have hidden the only running account of what the tool is doing.
        splitter.setChildrenCollapsible(False)
        splitter.setSizes([540, 220])

        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)
        right_layout.addWidget(header)
        right_layout.addWidget(splitter, 1)

        central = QWidget()
        central_layout = QHBoxLayout(central)
        central_layout.setContentsMargins(0, 0, 0, 0)
        central_layout.setSpacing(0)
        central_layout.addWidget(self._nav)
        central_layout.addWidget(right, 1)
        self.setCentralWidget(central)

    def _build_pages(self) -> None:
        """
        Resolve every spec into a widget and register it in the nav and the stack together.

        The two are appended in lockstep, which is what lets the nav row and the stack index be
        the same number and removes any need for a lookup table between them.

        TAGS: gui, navigation, layout
        """
        for spec in self._specs:
            page = load_page(spec, self._controller)
            self._pages[spec.key] = page
            self._stack.addWidget(page)

            item = QListWidgetItem(spec.title)
            item.setToolTip(spec.summary)
            item.setData(Qt.ItemDataRole.UserRole, spec.key)
            self._nav.addItem(item)

    def _connect_signals(self) -> None:
        """
        Wire the nav to the stack and the controller to the two views that display it.

        TAGS: gui, controllers, navigation
        """
        self._nav.currentRowChanged.connect(self._on_nav_row_changed)
        self._controller.log.batch.connect(self._log_pane.append_batch)
        self._controller.status_changed.connect(self._on_status_changed)
        self._controller.failed.connect(self._on_failed)
        self._controller.transport_opened.connect(self._on_transport_changed)
        self._controller.transport_closed.connect(self._on_transport_changed)

    # ----------------------------------------------------------------------------------
    # The pieces a caller or a test reaches for
    # ----------------------------------------------------------------------------------

    @property
    def controller(self) -> AppController:
        """
        The services this window was built around.

        TAGS: gui, controllers
        """
        return self._controller

    @property
    def nav(self) -> QListWidget:
        """
        The left-hand navigation list.

        TAGS: gui, navigation
        """
        return self._nav

    @property
    def stack(self) -> QStackedWidget:
        """
        The page stack the nav selects into.

        TAGS: gui, navigation
        """
        return self._stack

    @property
    def log_pane(self) -> LogPane:
        """
        The output view along the bottom of the shell.

        TAGS: gui, presentation
        """
        return self._log_pane

    @property
    def page_keys(self) -> tuple[str, ...]:
        """
        Every registered page key, in nav order.

        TAGS: gui, navigation, summary
        """
        return tuple(spec.key for spec in self._specs)

    @property
    def current_page_key(self) -> str:
        """
        The key of the page currently on screen, or an empty string when there is none.

        TAGS: gui, navigation
        """
        row = self._nav.currentRow()
        if 0 <= row < len(self._specs):
            return self._specs[row].key
        return ""

    def page(self, key: str) -> QWidget | None:
        """
        The widget registered for a page key, or None when the key is unknown.

        TAGS: gui, navigation, lookup
        """
        return self._pages.get(key)

    def spec_for(self, key: str) -> PageSpec | None:
        """
        The spec behind a page key, or None when the key is unknown.

        TAGS: gui, navigation, lookup
        """
        return next((spec for spec in self._specs if spec.key == key), None)

    def select_page(self, key: str) -> bool:
        """
        Show the page with this key, reporting whether the key was one this window knows.

        Returns a bool rather than raising because the caller is usually a command-line argument
        or a link from another page, and a typo there should be answerable rather than fatal.

        TAGS: gui, navigation
        """
        for row, spec in enumerate(self._specs):
            if spec.key == key:
                self._nav.setCurrentRow(row)
                return True
        return False

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _on_nav_row_changed(self, row: int) -> None:
        """
        Move the stack to the selected row and retitle the header to match.

        TAGS: gui, navigation, layout
        """
        if not 0 <= row < len(self._specs):
            return
        spec = self._specs[row]
        self._stack.setCurrentIndex(row)
        self._title_label.setText(spec.title)
        self._summary_label.setText(spec.summary)

    def _on_status_changed(self, text: str) -> None:
        """
        Mirror a controller status into the status bar.

        Shown with no timeout: a deployment status that erased itself after a few seconds would
        leave the operator with no record of where the run got to.

        TAGS: gui, presentation, controllers
        """
        self.statusBar().showMessage(text)

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Surface a failed operation in the status bar; the traceback is already in the log.

        TAGS: gui, error-handling, presentation
        """
        del exc
        self.statusBar().showMessage(message)

    def _on_transport_changed(self, *args: object) -> None:
        """
        Refresh the target label when a channel opens or closes.

        Accepts the transport argument the open signal carries and the nothing the close signal
        carries, so one slot serves both rather than two slots differing by an unused parameter.

        TAGS: gui, transport, presentation
        """
        del args
        self._target_label.setText(self._controller.describe_target())
