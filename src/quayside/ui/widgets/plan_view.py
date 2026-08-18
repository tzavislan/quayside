"""
The plan an operator approves: every step in order, with the ones that reach past this site marked.

One thing on this screen matters more than everything else on it. Most steps can only break the
site being deployed; a few — registering a global IIS module, recycling a pool other sites run in —
reach every business hosted on the machine. If those two look alike in a list of fourteen rows, the
operator approves the second kind believing it is the first, and finds out when somebody else's
shop stops taking orders.

So a server-global step is drawn in the failure colour, in bold, on a raised background, with the
words spelled out rather than abbreviated, and the note above the table counts them before the
reader reaches the first row. A site-local step is drawn as ordinary body text: making *everything*
loud is the same as making nothing loud.

Each row expands to the literal command text the step will send. Approving a summary is not
approving a deployment — the operator agrees to the characters that go down the wire, which is why
they are shown in a fixed-width font where a doubled space and a trailing one are visible.

The same widget renders the plan during the apply, with a status column that fills in as the
journal records each step. Two tables would eventually disagree about which step is which.

TAGS: gui, pyside6, plan, plan-step, risk, server-global, gate, command-preview, approval, layout
LINKS:
- src/quayside/core/models/plan.py — PlanStep, RiskLevel and StepStatus, the shapes rendered here
- src/quayside/core/safety/gates.py — GateRequest, whose phrase is shown beside a gated step
- src/quayside/ui/theme.py — severity_color and the monospace font; no colour is chosen here
- src/quayside/ui/pages/deploy/plan_page.py — the stage that reviews a plan
- src/quayside/ui/pages/deploy/apply_page.py — the stage that runs one and fills in the status
"""

from __future__ import annotations

from collections.abc import Sequence

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor, QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHeaderView,
    QLabel,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from quayside.core.models import PlanStep, StepStatus
from quayside.core.safety import GateRequest
from quayside.ui.theme import DARK, monospace_font, severity_color

__all__ = [
    "COLUMNS",
    "SERVER_GLOBAL_LABEL",
    "SITE_LOCAL_LABEL",
    "STATUS_SEVERITY",
    "PlanView",
    "status_label",
    "status_severity",
]

COLUMNS: tuple[str, ...] = ("Step", "Blast radius", "Runs on", "Gate", "Status")

# Spelled out, in capitals, and never abbreviated. "SG" in a column would be read past.
SERVER_GLOBAL_LABEL = "SERVER-GLOBAL"
SITE_LOCAL_LABEL = "Site-local"

# Which severity colour each terminal step status is drawn in. A skipped step is `info` rather than
# `pass`: the planner emits steps that turn out to be unnecessary, and colouring one green would
# claim work was done that was not.
STATUS_SEVERITY: dict[StepStatus, str] = {
    StepStatus.PENDING: "",
    StepStatus.RUNNING: "info",
    StepStatus.SUCCEEDED: "pass",
    StepStatus.FAILED: "fail",
    StepStatus.SKIPPED: "info",
    StepStatus.ROLLED_BACK: "warn",
}

_STEP_ID_ROLE = Qt.ItemDataRole.UserRole

_STEP_COLUMN = 0
_RISK_COLUMN = 1
_TARGET_COLUMN = 2
_GATE_COLUMN = 3
_STATUS_COLUMN = 4


def status_severity(status: StepStatus | str) -> str:
    """
    The severity name one step status is drawn in, tolerating the raw journal spelling.

    The journal records a status as its string value, so both forms arrive here; an unknown one
    yields ordinary body text rather than raising, because a status nobody recognises must still
    appear in the table.

    TAGS: gui, step-status, severity, presentation, defensive
    """
    if isinstance(status, StepStatus):
        return STATUS_SEVERITY.get(status, "")
    try:
        return STATUS_SEVERITY.get(StepStatus(str(status)), "")
    except ValueError:
        return ""


def status_label(status: StepStatus | str) -> str:
    """
    The words a step status is shown as, whichever spelling it arrived in.

    The journal records a status as its raw string value, and a table that showed `rolled_back`
    beside `Succeeded` would read as two different vocabularies. An unrecognised value is shown
    verbatim rather than dropped: a status nobody knows about still has to appear.

    TAGS: gui, step-status, presentation, normalization, defensive
    """
    if isinstance(status, StepStatus):
        return status.label
    try:
        return StepStatus(str(status)).label
    except ValueError:
        return str(status)


class PlanView(QWidget):
    """
    A note, a tree of steps, and — when the planner refused — the sentence explaining why.

    Call `show_plan` with the plan's steps and its gate requests. `show_refusal` puts a `PlanError`
    on screen in place of the table, because a planner that will not build a plan is an ordinary
    outcome with a readable reason, not a crash.

    TAGS: gui, pyside6, plan, risk, server-global, layout, presentation
    LINKS:
    - src/quayside/controllers/deploy_controller.py — emits either a plan or the refusal text
    """

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("planView")
        self._items: dict[str, QTreeWidgetItem] = {}

        self._note = QLabel()
        self._note.setObjectName("planNote")
        self._note.setWordWrap(True)

        self._refusal = QLabel()
        self._refusal.setObjectName("planRefusal")
        self._refusal.setWordWrap(True)
        self._refusal.setAlignment(Qt.AlignmentFlag.AlignTop)
        self._refusal.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._refusal.setStyleSheet(f"color: {severity_color('fail')};")
        self._refusal.hide()

        self._tree = QTreeWidget()
        self._configure_tree()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        layout.addWidget(self._note)
        layout.addWidget(self._refusal)
        layout.addWidget(self._tree, 1)

    def _configure_tree(self) -> None:
        """
        Set the properties that make the plan readable and impossible to edit.

        TAGS: gui, pyside6, layout, read-only
        """
        self._tree.setObjectName("planTree")
        self._tree.setColumnCount(len(COLUMNS))
        self._tree.setHeaderLabels(list(COLUMNS))
        self._tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._tree.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._tree.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._tree.setUniformRowHeights(False)
        self._tree.setRootIsDecorated(True)
        self._tree.setAlternatingRowColors(False)
        header = self._tree.header()
        header.setSectionResizeMode(_STEP_COLUMN, QHeaderView.ResizeMode.Stretch)
        for column in (_RISK_COLUMN, _TARGET_COLUMN, _GATE_COLUMN, _STATUS_COLUMN):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        header.setHighlightSections(False)

    # ----------------------------------------------------------------------------------
    # Rendering
    # ----------------------------------------------------------------------------------

    def show_plan(
        self,
        steps: Sequence[PlanStep],
        gates: Sequence[GateRequest] = (),
        *,
        note: str = "",
    ) -> None:
        """
        Draw a plan, in order, with its server-global steps marked and its gates named.

        TAGS: gui, plan, plan-step, risk, gate, presentation, ordering
        """
        self._refusal.hide()
        self._tree.show()
        self._tree.clear()
        self._items = {}

        phrases = {request.step_id: request for request in gates}
        for ordinal, step in enumerate(steps, start=1):
            item = self._build_item(ordinal, step, phrases.get(step.id))
            self._tree.addTopLevelItem(item)
            self._items[step.id] = item

        self._note.setText(note or self._default_note(steps))
        self._note.setStyleSheet(
            f"color: {severity_color('fail')};"
            if any(step.is_server_global for step in steps)
            else ""
        )
        self._note.setVisible(bool(self._note.text()))

    def show_refusal(self, message: str) -> None:
        """
        Put the planner's own refusal on screen in place of a table.

        The engine's sentence is used verbatim: it names the thing that is missing and what to
        supply instead, which is more than any wording invented here could.

        TAGS: gui, plan, error-handling, presentation, ux
        """
        self._tree.clear()
        self._items = {}
        self._tree.hide()
        self._note.setText("No plan was built.")
        self._note.setStyleSheet(f"color: {severity_color('fail')};")
        self._note.setVisible(True)
        self._refusal.setText(message)
        self._refusal.show()

    def _build_item(
        self, ordinal: int, step: PlanStep, gate: GateRequest | None
    ) -> QTreeWidgetItem:
        """
        One step as a row, with its command preview as the child that expands beneath it.

        TAGS: gui, plan-step, command-preview, risk, presentation
        """
        item = QTreeWidgetItem(
            [
                f"{ordinal}. {step.title}",
                SERVER_GLOBAL_LABEL if step.is_server_global else SITE_LOCAL_LABEL,
                step.target.label,
                gate.gate_id.value if gate is not None else (step.gate.value if step.gate else ""),
                "",
            ]
        )
        item.setData(_STEP_COLUMN, _STEP_ID_ROLE, step.id)
        item.setToolTip(_STEP_COLUMN, step.description or step.title)
        if step.is_server_global:
            self._mark_server_global(item)
        if gate is not None:
            item.setToolTip(_GATE_COLUMN, gate.prompt())
        elif step.gate is not None:
            item.setToolTip(_GATE_COLUMN, step.gate.detail)
        if not step.reversible:
            item.setToolTip(
                _RISK_COLUMN,
                f"{item.toolTip(_RISK_COLUMN)}\nThis step cannot be undone by a rollback.".strip(),
            )

        detail = QTreeWidgetItem([self._detail_text(step), "", "", "", ""])
        detail.setFirstColumnSpanned(True)
        detail.setFont(_STEP_COLUMN, monospace_font(9))
        detail.setFlags(Qt.ItemFlag.ItemIsEnabled)
        item.addChild(detail)
        return item

    def _mark_server_global(self, item: QTreeWidgetItem) -> None:
        """
        Make a step that reaches past this site impossible to mistake for one that does not.

        Three cues rather than one: the failure colour, a bold face, and a raised background. Any
        single cue is one accessibility setting or one washed-out laptop panel away from invisible,
        and this is the distinction the whole screen exists to carry.

        TAGS: gui, risk, server-global, contrast, accessibility, safety
        """
        colour = QBrush(QColor(severity_color("fail")))
        background = QBrush(QColor(DARK.surface_raised))
        font = QFont(self._tree.font())
        font.setBold(True)
        for column in range(len(COLUMNS)):
            item.setForeground(column, colour)
            item.setBackground(column, background)
            item.setFont(column, font)
        item.setToolTip(
            _RISK_COLUMN,
            "This step reaches every site on the server, not only the one being deployed.",
        )

    @staticmethod
    def _detail_text(step: PlanStep) -> str:
        """
        The expanded body of one row: what the step is for, then exactly what it will run.

        TAGS: gui, plan-step, command-preview, approval
        """
        parts: list[str] = []
        if step.description:
            parts.append(step.description)
        parts.append(step.preview_text or "(this step issues no command)")
        return "\n".join(parts)

    @staticmethod
    def _default_note(steps: Sequence[PlanStep]) -> str:
        """
        The sentence above the table, which counts the server-global steps before anyone reads one.

        TAGS: gui, plan, risk, server-global, summary, presentation
        """
        if not steps:
            return "This plan has no steps."
        wide = [step for step in steps if step.is_server_global]
        if not wide:
            return (
                f"{len(steps)} steps, every one of them site-local: nothing here can affect "
                "another site on this server."
            )
        named = ", ".join(step.title for step in wide)
        return (
            f"{len(steps)} steps, {len(wide)} of them server-global and marked below: {named}. "
            "A server-global step affects every site hosted on this machine."
        )

    # ----------------------------------------------------------------------------------
    # Status, filled in while the plan runs
    # ----------------------------------------------------------------------------------

    def set_status(self, step_id: str, status: StepStatus | str, detail: str = "") -> None:
        """
        Report where one step stands, colouring the cell by what the status means.

        A server-global row keeps its own foreground: the status colour is applied to the status
        cell alone, so a step that succeeded does not stop being the step that recycles every
        application pool on the machine.

        TAGS: gui, step-status, execution, severity, presentation
        """
        item = self._items.get(step_id)
        if item is None:
            return
        item.setText(_STATUS_COLUMN, status_label(status))
        severity = status_severity(status)
        if severity:
            item.setForeground(_STATUS_COLUMN, QBrush(QColor(severity_color(severity))))
        if detail:
            item.setToolTip(_STATUS_COLUMN, detail)

    def clear_statuses(self) -> None:
        """
        Empty the status column, for a plan about to be applied again.

        TAGS: gui, step-status, presentation
        """
        for item in self._items.values():
            item.setText(_STATUS_COLUMN, "")
            item.setToolTip(_STATUS_COLUMN, "")

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def tree(self) -> QTreeWidget:
        """
        The underlying tree.

        TAGS: gui, pyside6
        """
        return self._tree

    @property
    def note_text(self) -> str:
        """
        The sentence above the table.

        TAGS: gui, presentation, summary
        """
        return self._note.text()

    @property
    def refusal_text(self) -> str:
        """
        The planner's refusal, or an empty string when a plan is on screen.

        Asked with `isHidden` rather than `isVisible`, so a headless test can tell the two apart
        before any window has been shown.

        TAGS: gui, error-handling, presentation, headless-qt
        """
        return self._refusal.text() if not self._refusal.isHidden() else ""

    @property
    def step_ids(self) -> tuple[str, ...]:
        """
        Every step id currently drawn, in plan order.

        TAGS: gui, plan-step, lookup, ordering
        """
        return tuple(
            str(self._tree.topLevelItem(row).data(_STEP_COLUMN, _STEP_ID_ROLE))
            for row in range(self._tree.topLevelItemCount())
        )

    def item_for(self, step_id: str) -> QTreeWidgetItem | None:
        """
        One step's row by id, or None when the plan on screen has no such step.

        TAGS: gui, lookup
        """
        return self._items.get(step_id)

    def risk_text(self, step_id: str) -> str:
        """
        The blast-radius cell for one step.

        TAGS: gui, risk, server-global, lookup
        """
        item = self._items.get(step_id)
        return item.text(_RISK_COLUMN) if item is not None else ""

    def status_text(self, step_id: str) -> str:
        """
        The status cell for one step, empty until the apply reports on it.

        TAGS: gui, step-status, lookup
        """
        item = self._items.get(step_id)
        return item.text(_STATUS_COLUMN) if item is not None else ""

    def risk_color(self, step_id: str) -> str:
        """
        The colour one step's blast-radius cell is drawn in, as a `#rrggbb` string.

        TAGS: gui, risk, contrast, lookup
        """
        item = self._items.get(step_id)
        if item is None:
            return ""
        return item.foreground(_RISK_COLUMN).color().name()

    def command_text(self, step_id: str) -> str:
        """
        The command preview folded under one step.

        TAGS: gui, command-preview, approval, lookup
        """
        item = self._items.get(step_id)
        if item is None or item.childCount() == 0:
            return ""
        return item.child(0).text(_STEP_COLUMN)

    def expand_all(self) -> None:
        """
        Show every command preview at once.

        TAGS: gui, command-preview, layout
        """
        self._tree.expandAll()
