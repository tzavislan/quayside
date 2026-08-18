"""
What is already on the server, laid out so that "we are a guest here" is the first thing you read.

A header naming the machine and the age of the picture, then five tabs of evidence: sites, their
application pools, the certificates HTTP.sys serves, every claim on every port, and the Node
already running. Nothing on this page changes anything — the collector behind it calls no mutating
cmdlet, which a meta test proves — so it is safe to open against a box that is serving nine other
businesses.

The page decides nothing. Every judgement it displays — this site is somebody else's, this
reservation is stale, this certificate expires in five weeks — was made in
`InventoryController` and arrives as text plus a severity name. What this file owns is the layout,
the wiring, and the rule that no tab is ever silently blank.

Refresh is explicit and is never automatic. Reading is harmless, but a page that reached out to a
stranger's production server merely because somebody clicked a nav entry would be taking an action
nobody asked for, and this tool's whole posture is that actions against that machine are asked
for out loud.

TAGS: gui, pyside6, layout, inventory, port-conflict, ux, navigation
LINKS:
- src/quayside/controllers/inventory_controller.py — collects the snapshot and builds every table
- src/quayside/ui/widgets/snapshot_header.py — the target, age and Refresh banner at the top
- src/quayside/ui/widgets/evidence_table.py — the grid each of the five tabs is drawn in
- src/quayside/ui/theme.py — severity_color, so no colour is chosen in this file
- src/quayside/ui/pages/README.md — the page contract this implements
"""

from __future__ import annotations

from PySide6.QtWidgets import QTabWidget, QVBoxLayout, QWidget

from quayside.controllers.app_controller import AppController
from quayside.controllers.inventory_controller import TABLE_SPECS, InventoryController
from quayside.ui.widgets.evidence_table import EvidenceTable
from quayside.ui.widgets.snapshot_header import SnapshotHeader

__all__ = ["InventoryPage"]


class InventoryPage(QWidget):
    """
    The inventory stage: one header, five tabs, and a controller that owns everything they show.

    Constructed with the session's `AppController`, per the page contract. It builds its own
    `InventoryController` because the snapshot belongs to this stage; other stages that need one
    later will be handed it rather than collecting a second.

    TAGS: gui, pyside6, layout, inventory
    LINKS:
    - src/quayside/controllers/inventory_controller.py — the controller constructed here
    """

    def __init__(self, controller: AppController, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("inventoryPage")
        self._inventory = InventoryController(controller, parent=self)
        # The last failure, held so it survives the age line's own thirty-second redraw.
        self._notice = ""

        self._header = SnapshotHeader()
        self._tabs = QTabWidget()
        self._tables: dict[str, EvidenceTable] = {}

        self._build_layout()
        self._connect_signals()
        self._render()

    def _build_layout(self) -> None:
        """
        Header at the top, tabs filling everything below it, one table per tab.

        The tabs are built from `TABLE_SPECS` rather than listed again here, so a tab and the
        model that feeds it cannot come to disagree about its title or its key.

        TAGS: gui, layout, navigation
        """
        self._tabs.setObjectName("inventoryTabs")
        self._tabs.setDocumentMode(True)
        for key, (title, _columns) in TABLE_SPECS.items():
            table = EvidenceTable()
            table.setObjectName(f"{key}Table")
            self._tables[key] = table

            holder = QWidget()
            holder_layout = QVBoxLayout(holder)
            holder_layout.setContentsMargins(14, 12, 14, 12)
            holder_layout.addWidget(table)
            self._tabs.addTab(holder, title)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(14)
        layout.addWidget(self._header)
        layout.addWidget(self._tabs, 1)

    def _connect_signals(self) -> None:
        """
        Wire the button to the controller and every controller signal to the view it updates.

        TAGS: gui, controllers, navigation
        """
        self._header.refresh_requested.connect(self.refresh)
        self._inventory.started.connect(self._on_started)
        self._inventory.loaded.connect(self._on_loaded)
        self._inventory.failed.connect(self._on_failed)
        self._inventory.age_changed.connect(self._render_header)

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def inventory(self) -> InventoryController:
        """
        The controller that owns this stage's snapshot.

        TAGS: gui, controllers
        """
        return self._inventory

    @property
    def header(self) -> SnapshotHeader:
        """
        The banner naming the server and the age of its snapshot.

        TAGS: gui, presentation
        """
        return self._header

    @property
    def tabs(self) -> QTabWidget:
        """
        The five-tab container.

        TAGS: gui, navigation
        """
        return self._tabs

    @property
    def table_keys(self) -> tuple[str, ...]:
        """
        Every tab key, in the order the tabs appear.

        TAGS: gui, navigation, summary
        """
        return tuple(self._tables)

    def table(self, key: str) -> EvidenceTable | None:
        """
        One tab's grid by key, or None when the key is not one of the five.

        TAGS: gui, lookup
        """
        return self._tables.get(key)

    def select_tab(self, key: str) -> bool:
        """
        Show one tab by key, reporting whether the key was one this page knows.

        TAGS: gui, navigation
        """
        for index, candidate in enumerate(self._tables):
            if candidate == key:
                self._tabs.setCurrentIndex(index)
                return True
        return False

    def refresh(self) -> None:
        """
        Ask the controller to read the server again.

        The controller answers for itself when it cannot — nothing connected, or a collection
        already running — so this deliberately ignores the return value rather than duplicating
        the refusal message in a second place where it could drift.

        TAGS: gui, inventory, execution
        """
        self._inventory.refresh()

    # ----------------------------------------------------------------------------------
    # Rendering
    # ----------------------------------------------------------------------------------

    def _render(self) -> None:
        """
        Redraw the header and all five tables from whatever the controller currently holds.

        TAGS: gui, presentation, layout
        """
        self._render_header()
        models = self._inventory.tables()
        for key, table in self._tables.items():
            model = models.get(key)
            if model is not None:
                table.show_table(model)

    def _render_header(self) -> None:
        """
        Redraw the three header lines, including the age, which changes with no new snapshot.

        A failure never displaces the age line. The tables on screen are still a true picture of
        the moment they were taken, and how old that moment is remains the most important thing
        said about them even when the most recent attempt to replace them failed.

        TAGS: gui, presentation, staleness, failure-messages
        """
        text, severity = self._inventory.age_line()
        self._header.set_target(self._inventory.target_line())
        self._header.set_age(text, severity)
        if self._notice:
            self._header.set_summary(self._notice, "fail")
        else:
            self._header.set_summary(self._inventory.summary_line())

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _on_started(self) -> None:
        """
        Show the collection running, and say so in the tabs that have nothing in them yet.

        TAGS: gui, execution, ux
        """
        self._notice = ""
        self._header.set_busy(True)
        self._render()

    def _on_loaded(self, snapshot: object) -> None:
        """
        Draw a completed snapshot.

        The snapshot arrives on the signal and is deliberately not read here: the controller
        already holds it, and a page that unpacked the payload itself would be a second place
        where a model is built out of engine objects.

        TAGS: gui, inventory, presentation
        """
        del snapshot
        self._notice = ""
        self._header.set_busy(False)
        self._render()

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Report a failed collection in the header and leave the previous snapshot on screen.

        The old tables stay because they are still true of the moment they were taken, and their
        age line says how long ago that was. Blanking them would replace known-old information
        with none at all.

        TAGS: gui, error-handling, presentation, staleness
        """
        del exc
        self._notice = message
        self._header.set_busy(False)
        self._render_header()
