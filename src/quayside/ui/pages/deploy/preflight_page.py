"""
Stage three: run the eighteen checks against this request, and read every one of them.

This is the stage the whole tool exists for. The server belongs to somebody else's running
business, and these checks are the difference between "the deployment looked fine" and "the
deployment was shown not to collide with the nine sites already on the box".

**A single FAIL stops the wizard here, and this page offers no way past it.** There is no override
control, no "proceed anyway", no modifier key, and adding one would be the defect — a guarantee
with an escape hatch is a default, not a guarantee. A failure is a condition on the server that has
to change; when it has, the checks are run again and they say so.

**A WARN is acknowledged one row at a time.** A warning does not block the deployment, but somebody
has to have read it, and a single "accept all" control is one people learn to press without
reading. The count of outstanding acknowledgements is what holds Next closed until each has been
ticked individually.

Running the checks reads the server and changes nothing on it: the collector calls no mutating
cmdlet, and every check is a pure function of the snapshot it produced.

TAGS: gui, pyside6, preflight, safety-check, severity, approval, veto, read-only, layout
LINKS:
- src/quayside/controllers/deploy_controller.py — run_checks, preflight_clears and the warnings
- src/quayside/ui/widgets/check_list.py — the rows, their evidence and their checkboxes
- src/quayside/core/safety/checks/registry.py — the eighteen checks and the order they run in
- src/quayside/ui/pages/deploy/wizard.py — the shell that reads can_advance
- src/quayside/ui/theme.py — severity_color, so no verdict is given a colour here
"""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.deploy_controller import DeployController
from quayside.ui.theme import severity_color
from quayside.ui.widgets.check_list import CheckList

__all__ = ["PreflightStage"]

_IDLE = "Run checks"
_BUSY = "Reading the server..."


class PreflightStage(QWidget):
    """
    The verdict list, the counts above it, and the one sentence saying whether this may proceed.

    `changed` fires on every acknowledgement and every finished run, because both can move the
    wizard's Next button.

    TAGS: gui, pyside6, preflight, severity, approval, layout
    LINKS:
    - src/quayside/ui/pages/deploy/wizard.py — connects `changed` and calls `refresh`
    """

    changed = Signal()

    def __init__(self, deploy: DeployController, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("deployPreflightStage")
        self._deploy = deploy

        self._run = QPushButton(_IDLE)
        self._run.setObjectName("preflightRunButton")
        self._run.setProperty("primary", "true")
        self._summary = QLabel()
        self._summary.setObjectName("preflightSummary")
        self._summary.setWordWrap(True)
        self._verdict = QLabel()
        self._verdict.setObjectName("preflightVerdict")
        self._verdict.setWordWrap(True)
        self._checks = CheckList()

        self._build_layout()
        self._connect_signals()
        self.refresh()

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        The action and the counts on one line, the verdict beneath them, then the rows.

        TAGS: gui, layout
        """
        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        top.setSpacing(14)
        top.addWidget(self._run)
        top.addWidget(self._summary, 1)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        layout.addLayout(top)
        layout.addWidget(self._verdict)
        layout.addWidget(self._checks, 1)

    def _connect_signals(self) -> None:
        """
        Wire the action, the acknowledgements, and the controller results this stage draws.

        TAGS: gui, controllers, approval
        """
        self._run.clicked.connect(self.run_checks)
        self._checks.acknowledged.connect(self._on_acknowledged)
        self._deploy.preflight_finished.connect(self._on_finished)
        self._deploy.busy_changed.connect(self._on_busy)
        self._deploy.failed.connect(self._on_failed)

    # ----------------------------------------------------------------------------------
    # The wizard's contract
    # ----------------------------------------------------------------------------------

    def can_advance(self) -> bool:
        """
        Whether preflight permits this deployment to be planned.

        Delegated entirely to the controller. A page that decided this for itself would be a widget
        deciding whether a deployment is safe, and there would then be two answers to the question
        that matters most in the application.

        TAGS: gui, preflight, safety, veto, approval
        """
        return self._deploy.preflight_clears

    def refresh(self) -> None:
        """
        Redraw the counts, the verdict sentence and the button state from the controller.

        TAGS: gui, preflight, presentation, ux
        """
        busy = self._deploy.is_busy
        self._run.setEnabled(not busy and self._deploy.spec is not None)
        self._run.setText(_BUSY if busy else _IDLE)

        outcome = self._deploy.preflight
        if outcome is None:
            self._summary.setText("Nothing has been checked yet.")
            self._summary.setStyleSheet("")
            self._set_verdict(
                "Press Run checks. The collector reads this server and changes nothing on it.",
                "",
            )
        else:
            report = outcome.report
            self._summary.setText(
                f"{report.summary_line} against {outcome.snapshot.system.hostname or 'the server'}."
            )
            self._summary.setStyleSheet(
                f"color: {severity_color(report.worst_severity.name)};"
            )
            self._set_verdict(*self._verdict_for())
        self.changed.emit()

    def run_checks(self) -> None:
        """
        Read the server and run every check against the current request.

        TAGS: gui, preflight, safety-check, execution
        """
        self._checks.set_empty_note("Reading the server ...")
        self._checks.clear()
        self._deploy.run_checks()

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def run_button(self) -> QPushButton:
        """
        The button that runs the checks.

        TAGS: gui, pyside6
        """
        return self._run

    @property
    def check_list(self) -> CheckList:
        """
        The verdict rows.

        TAGS: gui, preflight, presentation
        """
        return self._checks

    @property
    def summary(self) -> str:
        """
        The counts line beside the button.

        TAGS: gui, presentation, summary
        """
        return self._summary.text()

    @property
    def verdict(self) -> str:
        """
        The sentence saying whether this deployment may be planned, and why not when it may not.

        TAGS: gui, preflight, safety, presentation
        """
        return self._verdict.text()

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _verdict_for(self) -> tuple[str, str]:
        """
        The verdict sentence and its severity, in the order the operator has to act on them.

        Failures first, because a failure cannot be cleared from this screen at all and there is no
        point asking somebody to tick eight boxes for a run that is going nowhere.

        TAGS: gui, preflight, severity, veto, presentation
        """
        outcome = self._deploy.preflight
        if outcome is None:
            return ("", "")
        failures = outcome.report.failures
        if failures:
            names = ", ".join(result.name for result in failures)
            return (
                f"{len(failures)} check(s) failed: {names}. A failure is a condition on this "
                "server that has to change before anything is planned against it — there is no "
                "override here, and the remedy is in each row's details.",
                "fail",
            )
        outstanding = self._deploy.outstanding_warnings
        if outstanding:
            return (
                f"{len(outstanding)} warning(s) still to acknowledge: {', '.join(outstanding)}. "
                "A warning does not stop the deployment, but somebody has to have read it.",
                "warn",
            )
        return (
            "Nothing blocks this deployment and every warning has been acknowledged.",
            "pass",
        )

    def _set_verdict(self, text: str, severity: str) -> None:
        """
        Put the verdict sentence on screen in the colour that carries its weight.

        TAGS: gui, presentation, severity
        """
        self._verdict.setText(text)
        self._verdict.setStyleSheet(f"color: {severity_color(severity)};" if severity else "")

    def _on_finished(self, outcome: object) -> None:
        """
        Draw a finished preflight pass, worst rows first.

        TAGS: gui, preflight, presentation
        """
        del outcome
        current = self._deploy.preflight
        if current is not None:
            self._checks.show_results(current.report.results, self._deploy.acknowledged)
        self.refresh()

    def _on_acknowledged(self, name: str, accepted: bool) -> None:
        """
        Record one acknowledgement and re-evaluate whether the stage may be left.

        The rows are not redrawn: rebuilding the list under the cursor would move the box the
        operator just clicked out from under it.

        TAGS: gui, approval, severity, ux
        """
        self._deploy.acknowledge(name, accepted)
        self.refresh()

    def _on_busy(self, busy: bool) -> None:
        """
        Reflect work in flight in the button, and restore the empty note afterwards.

        TAGS: gui, execution, ux
        """
        if not busy:
            self._checks.set_empty_note("No checks have been run yet.")
        self.refresh()

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Report a failed run in the verdict line; the traceback is already in the log.

        TAGS: gui, error-handling, presentation
        """
        del exc
        self._set_verdict(message, "fail")
