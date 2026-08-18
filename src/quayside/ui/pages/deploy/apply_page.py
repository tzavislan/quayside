"""
Stage five: confirm the gates, run the plan, and unwind it if a step goes wrong.

Two orderings on this screen are safety properties rather than layout preferences.

**Every gate is confirmed before the apply starts, never during it.** By the time commands are
going out the operator has approved and may well have walked away, and a dialog that appeared
mid-run would arrive at precisely the moment people click through to make it stop. The gates are
listed above the Apply button, each one confirmed by typing the name of the thing it affects, and
Apply stays disabled until none is outstanding. `PlanExecutor` checks them again for itself — a
question asked in an interface is not an enforcement point — but it never has to, because a plan
whose gates are unanswered is never started from here.

**Rollback is offered, not performed.** A failure on a box hosting nine other businesses is a
moment somebody may want to look at the server before anything else moves, so the executor is built
with `rollback_on_failure=False` and the unwind waits behind a button. What it undid is then shown
in the same table, step by step, because "it rolled back" is not the same claim as "these four
steps were reversed and this one could not be".

Step status is read from the journal rather than from the log. The executor writes a durable record
before and after every step, and this page renders those records — the same lines an incident
investigation would read out of the file afterwards.

TAGS: gui, pyside6, execution, apply, gate, confirmation, rollback, journal, step-status, layout
LINKS:
- src/quayside/controllers/deploy_controller.py — start_apply, start_rollback and journal_record
- src/quayside/ui/widgets/gate_dialog.py — the typed confirmation each gate needs
- src/quayside/ui/widgets/plan_view.py — the table, which fills its status column as records arrive
- src/quayside/core/executor/engine.py — the executor these signals come from
- src/quayside/core/executor/journal.py — the record kinds this page interprets
"""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.deploy_controller import DeployController
from quayside.core.executor import ROLLBACK_STEP, STEP_FINISHED, STEP_STARTED, JournalRecord
from quayside.core.models import StepStatus
from quayside.core.safety import GateRequest
from quayside.ui.theme import severity_color
from quayside.ui.widgets.gate_dialog import GateDialog
from quayside.ui.widgets.plan_view import PlanView

__all__ = ["ApplyStage"]


class ApplyStage(QWidget):
    """
    The gates, the Apply button, the running plan, and the unwind that may follow it.

    `changed` fires whenever a gate is confirmed or a run ends, so the wizard can redraw its
    footer; this is the last stage, so `can_advance` is always false.

    TAGS: gui, pyside6, execution, apply, gate, rollback, layout
    LINKS:
    - src/quayside/ui/pages/deploy/wizard.py — connects `changed` and calls `refresh`
    """

    changed = Signal()

    def __init__(self, deploy: DeployController, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("deployApplyStage")
        self._deploy = deploy
        self._gate_buttons: dict[str, QPushButton] = {}
        self._unwound: tuple[object, ...] = ()

        self._gates = QVBoxLayout()
        self._gates.setContentsMargins(18, 14, 18, 14)
        self._gates.setSpacing(8)
        self._gate_note = QLabel()
        self._gate_note.setObjectName("applyGateNote")
        self._gate_note.setWordWrap(True)
        self._gates.addWidget(self._gate_note)

        self._apply = QPushButton("Apply this plan")
        self._apply.setObjectName("applyButton")
        self._apply.setProperty("primary", "true")
        self._rollback = QPushButton("Roll back")
        self._rollback.setObjectName("rollbackButton")
        self._rollback.setEnabled(False)

        self._status = QLabel()
        self._status.setObjectName("applyStatus")
        self._status.setWordWrap(True)
        self._view = PlanView()

        self._build_layout()
        self._connect_signals()
        self.refresh()

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        Gates at the top, then the actions and the run status, then the plan and its progress.

        TAGS: gui, layout
        """
        panel = QFrame()
        panel.setObjectName("applyGatePanel")
        panel.setProperty("panel", "true")
        panel.setLayout(self._gates)

        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addWidget(self._apply)
        actions.addWidget(self._rollback)
        actions.addWidget(self._status, 1)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        layout.addWidget(panel)
        layout.addLayout(actions)
        layout.addWidget(self._view, 1)

    def _connect_signals(self) -> None:
        """
        Wire the two actions and every controller signal this stage draws from.

        TAGS: gui, controllers, execution
        """
        self._apply.clicked.connect(self.start_apply)
        self._rollback.clicked.connect(self._deploy.start_rollback)
        self._deploy.plan_built.connect(self._on_plan)
        self._deploy.gate_confirmed.connect(lambda _request: self.refresh())
        self._deploy.journal_record.connect(self._on_record)
        self._deploy.apply_finished.connect(self._on_applied)
        self._deploy.rollback_finished.connect(self._on_rolled_back)
        self._deploy.busy_changed.connect(lambda _busy: self.refresh())
        self._deploy.failed.connect(self._on_failed)

    # ----------------------------------------------------------------------------------
    # The wizard's contract
    # ----------------------------------------------------------------------------------

    def can_advance(self) -> bool:
        """
        Always false: this is the last stage, and there is nowhere further to go.

        TAGS: gui, navigation
        """
        return False

    def refresh(self) -> None:
        """
        Redraw the gate rows, the buttons and the run status from the controller.

        TAGS: gui, execution, gate, presentation, ux
        """
        planned = self._deploy.planned
        busy = self._deploy.is_busy
        outstanding = {request.gate_id.value for request in self._deploy.outstanding_gates}

        for value, button in self._gate_buttons.items():
            confirmed = value not in outstanding
            button.setText("Confirmed" if confirmed else "Confirm...")
            button.setEnabled(not busy and not confirmed)

        if planned is None:
            self._gate_note.setText("Build a plan before anything can be applied.")
            self._gate_note.setStyleSheet("")
        elif not planned.gates:
            self._gate_note.setText("This plan needs no typed confirmation: no step is gated.")
            self._gate_note.setStyleSheet(f"color: {severity_color('pass')};")
        else:
            self._gate_note.setText(
                f"{len(planned.gates)} gate(s); {len(outstanding)} still to confirm. Each one is "
                "confirmed by typing the name of the thing it affects, before the apply starts."
            )
            self._gate_note.setStyleSheet(
                f"color: {severity_color('warn' if outstanding else 'pass')};"
            )

        self._apply.setEnabled(bool(planned) and not busy and not outstanding)
        outcome = self._deploy.applied
        self._rollback.setEnabled(
            outcome is not None and not busy and not outcome.result.succeeded
        )
        self.changed.emit()

    def start_apply(self) -> None:
        """
        Clear any previous run from the table and apply the plan.

        TAGS: gui, execution, apply
        """
        self._unwound = ()
        self._view.clear_statuses()
        self._set_status("Applying. Every command is in the log below.", "")
        self._deploy.start_apply()

    def confirm_gate(self, request: GateRequest) -> bool:
        """
        Open the typed confirmation for one gate and record it if the phrase matched.

        The dialog will not accept an unmatched phrase, and the ledger checks it again, so a
        `True` here means a confirmation the executor will honour.

        TAGS: gui, gate, confirmation, approval, safety
        """
        dialog = GateDialog(request, self)
        if dialog.exec() != int(GateDialog.DialogCode.Accepted):
            self._set_status(f"Gate {request.gate_id.value} was not confirmed.", "warn")
            self.refresh()
            return False
        confirmed = self._deploy.confirm_gate(request, dialog.typed)
        self._set_status(
            f"Gate {request.gate_id.value} confirmed." if confirmed
            else f"That phrase does not satisfy {request.gate_id.value}.",
            "pass" if confirmed else "fail",
        )
        self.refresh()
        return confirmed

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def apply_button(self) -> QPushButton:
        """
        The button that starts the apply.

        TAGS: gui, pyside6, execution
        """
        return self._apply

    @property
    def rollback_button(self) -> QPushButton:
        """
        The button that unwinds a failed apply.

        TAGS: gui, pyside6, rollback
        """
        return self._rollback

    @property
    def plan_view(self) -> PlanView:
        """
        The table whose status column fills in as the run proceeds.

        TAGS: gui, plan, step-status, presentation
        """
        return self._view

    @property
    def gate_note(self) -> str:
        """
        The sentence above the gate rows.

        TAGS: gui, gate, presentation
        """
        return self._gate_note.text()

    @property
    def status(self) -> str:
        """
        The one-line account of the run currently or most recently on screen.

        TAGS: gui, execution, presentation
        """
        return self._status.text()

    def gate_button(self, gate_id: str) -> QPushButton | None:
        """
        The confirm button for one gate by its id, or None when the plan has no such gate.

        TAGS: gui, gate, lookup
        """
        return self._gate_buttons.get(gate_id)

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _on_plan(self, planned: object) -> None:
        """
        Draw a new plan and rebuild the gate rows it needs.

        TAGS: gui, plan, gate, presentation
        """
        del planned
        current = self._deploy.planned
        self._unwound = ()
        self._rebuild_gates()
        if current is not None:
            self._view.show_plan(current.plan.steps, current.gates)
        self._set_status("", "")
        self.refresh()

    def _rebuild_gates(self) -> None:
        """
        Replace the gate rows with the ones this plan needs.

        TAGS: gui, gate, layout
        """
        for button in self._gate_buttons.values():
            self._gates.removeWidget(button.parentWidget())
            button.parentWidget().setParent(None)
        self._gate_buttons = {}

        planned = self._deploy.planned
        for request in planned.gates if planned is not None else ():
            self._gates.addWidget(self._gate_row(request))

    def _gate_row(self, request: GateRequest) -> QWidget:
        """
        One gate: what it is, and the button that opens its typed confirmation.

        TAGS: gui, gate, confirmation, layout
        """
        label = QLabel(f"{request.definition.title} — type: {request.expected_phrase}")
        label.setWordWrap(True)
        label.setToolTip(request.prompt())
        button = QPushButton("Confirm...")
        button.setObjectName(f"gateButton_{request.gate_id.value}")
        button.clicked.connect(lambda: self.confirm_gate(request))
        self._gate_buttons[request.gate_id.value] = button

        holder = QWidget()
        row = QHBoxLayout(holder)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(10)
        row.addWidget(label, 1)
        row.addWidget(button)
        return holder

    def _on_record(self, record: object) -> None:
        """
        Move one step's status, reading the journal record the executor just wrote.

        TAGS: gui, journal, step-status, execution
        """
        if not isinstance(record, JournalRecord) or not record.step_id:
            return
        if record.kind == STEP_STARTED:
            self._view.set_status(record.step_id, StepStatus.RUNNING)
        elif record.kind in (STEP_FINISHED, ROLLBACK_STEP):
            self._view.set_status(
                record.step_id, str(record.get("status", "")), str(record.get("error", ""))
            )

    def _on_applied(self, outcome: object) -> None:
        """
        Report how the run ended, and offer the unwind when it did not end well.

        TAGS: gui, execution, apply, rollback, presentation
        """
        del outcome
        applied = self._deploy.applied
        if applied is None:
            return
        result = applied.result
        detail = result.aborted_reason or result.summary_line
        if result.succeeded:
            self._set_status(f"{result.summary_line}. Journal: {applied.journal_path}", "pass")
        else:
            self._set_status(
                f"{detail} Nothing has been undone yet — press Roll back to unwind the steps "
                f"that ran. Journal: {applied.journal_path}",
                "fail",
            )
        self.refresh()

    def _on_rolled_back(self, results: object) -> None:
        """
        Say what the unwind actually reversed, step by step.

        A count alone would not do: a rollback that reversed four steps and could not reverse a
        fifth leaves work for a person, and the difference has to be on screen.

        TAGS: gui, rollback, step-status, presentation, failure-messages
        """
        self._unwound = tuple(results) if isinstance(results, tuple) else ()
        undone = [item for item in self._unwound if item.status is StepStatus.ROLLED_BACK]
        stuck = [item for item in self._unwound if item.status.is_failure]
        text = (
            f"Unwound {len(self._unwound)} step(s): {len(undone)} reversed, "
            f"{len(self._unwound) - len(undone) - len(stuck)} had nothing to undo."
        )
        if stuck:
            names = ", ".join(item.step_id for item in stuck)
            text += f" These could not be undone and need finishing by hand: {names}."
        self._set_status(text, "fail" if stuck else "warn")
        self.refresh()

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Report a refusal or a failure in the status line; the traceback is already in the log.

        TAGS: gui, error-handling, presentation
        """
        del exc
        self._set_status(message, "fail")

    def _set_status(self, text: str, severity: str) -> None:
        """
        Put the run's one-line account on screen in the colour that carries its weight.

        TAGS: gui, presentation, severity
        """
        self._status.setText(text)
        self._status.setStyleSheet(f"color: {severity_color(severity)};" if severity else "")
