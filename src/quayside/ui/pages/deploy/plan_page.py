"""
Stage four: build the plan, read every step, and see which of them reach past this site.

The planner is deliberately unhelpful in one specific way: it refuses rather than guessing. A
server with no `httpPlatformHandler` module and no installer supplied produces no plan; a snapshot
collected from a different machine produces no plan; a site name that already belongs to somebody
else produces no plan. **Every one of those is a normal outcome**, and this page renders the
planner's own sentence in place of a table rather than treating it as a crash — because that
sentence names the thing the operator has to supply, and the two fields at the top of this page are
where two of the three are supplied.

The table below is where approval actually happens. It shows the literal command text each step
will send, and it marks the steps whose blast radius is the whole machine. That distinction is the
single most important thing on the screen: most steps can only break the site being deployed, and
a few can interrupt every business hosted on the box.

TAGS: gui, pyside6, plan, planning, risk, server-global, gate, command-preview, approval, layout
LINKS:
- src/quayside/controllers/deploy_controller.py — build_plan, and the refusal it publishes
- src/quayside/ui/widgets/plan_view.py — the table, and how a server-global step is drawn
- src/quayside/core/planner/builder.py — the refusals, each with the remedy in its own message
- src/quayside/ui/pages/deploy/wizard.py — the shell that reads can_advance
- src/quayside/ui/theme.py — severity_color, so no risk level is given a colour here
"""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.deploy_controller import DeployController
from quayside.ui.theme import severity_color
from quayside.ui.widgets.plan_view import PlanView

__all__ = ["PlanStage"]


class PlanStage(QWidget):
    """
    The two packages a plan may need, the button that builds it, and the plan itself.

    `changed` fires whenever a plan appears or is refused, because both move the wizard's Next
    button.

    TAGS: gui, pyside6, plan, planning, approval, layout
    LINKS:
    - src/quayside/ui/pages/deploy/wizard.py — connects `changed` and calls `refresh`
    """

    changed = Signal()

    def __init__(self, deploy: DeployController, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("deployPlanStage")
        self._deploy = deploy

        self._module = QLineEdit()
        self._module.setObjectName("planModulePackageField")
        self._module.setPlaceholderText(
            "httpplatformhandler_amd64_en.msi — only needed if the server has no module"
        )
        self._node = QLineEdit()
        self._node.setObjectName("planNodeArchiveField")
        self._node.setPlaceholderText(
            "node-v22.20.0-win-x64.zip — only needed if the requested runtime is absent"
        )
        self._build = QPushButton("Build plan")
        self._build.setObjectName("planBuildButton")
        self._build.setProperty("primary", "true")
        self._summary = QLabel()
        self._summary.setObjectName("planSummary")
        self._summary.setWordWrap(True)
        self._view = PlanView()

        self._build_layout()
        self._connect_signals()
        self.refresh()

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        The two package fields, the action and the summary, then the plan table.

        TAGS: gui, layout
        """
        form = QFormLayout()
        form.setContentsMargins(18, 14, 18, 14)
        form.setHorizontalSpacing(14)
        form.setVerticalSpacing(9)
        form.addRow("HttpPlatformHandler package", self._file_row(self._module, "module"))
        form.addRow("Node runtime archive", self._file_row(self._node, "node"))

        panel = QFrame()
        panel.setObjectName("planInputsPanel")
        panel.setProperty("panel", "true")
        panel.setLayout(form)

        actions = QHBoxLayout()
        actions.setSpacing(12)
        actions.addWidget(self._build)
        actions.addWidget(self._summary, 1)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        layout.addWidget(panel)
        layout.addLayout(actions)
        layout.addWidget(self._view, 1)

    def _file_row(self, field: QLineEdit, key: str) -> QWidget:
        """
        One path field with the platform picker beside it.

        TAGS: gui, layout, filesystem
        """
        browse = QPushButton("Browse...")
        browse.setObjectName(f"plan{key.capitalize()}BrowseButton")
        browse.clicked.connect(lambda: self._on_browse(field))
        holder = QWidget()
        row = QHBoxLayout(holder)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(8)
        row.addWidget(field, 1)
        row.addWidget(browse)
        return holder

    def _connect_signals(self) -> None:
        """
        Wire the action and the two outcomes a planning attempt can have.

        TAGS: gui, controllers, planning
        """
        self._build.clicked.connect(self.build_plan)
        self._deploy.plan_built.connect(self._on_built)
        self._deploy.plan_refused.connect(self._on_refused)
        self._deploy.preflight_finished.connect(lambda _outcome: self.refresh())
        self._deploy.busy_changed.connect(lambda _busy: self.refresh())

    # ----------------------------------------------------------------------------------
    # The wizard's contract
    # ----------------------------------------------------------------------------------

    def can_advance(self) -> bool:
        """
        Whether a plan exists to approve.

        TAGS: gui, plan, approval
        """
        return self._deploy.planned is not None

    def refresh(self) -> None:
        """
        Redraw the summary and re-enable what is currently allowed.

        TAGS: gui, plan, presentation, ux
        """
        self._build.setEnabled(not self._deploy.is_busy and self._deploy.preflight is not None)
        planned = self._deploy.planned
        if planned is None:
            self._summary.setText("No plan yet.")
            self._summary.setStyleSheet("")
        else:
            gates = len(planned.gates)
            self._summary.setText(
                f"{planned.shape.label} — plan {planned.plan.short_hash}, "
                f"{len(planned.plan)} step(s), "
                f"{len(planned.plan.server_global_steps)} server-global, "
                f"{gates} gate(s) to confirm."
            )
            self._summary.setStyleSheet(
                f"color: {severity_color('warn' if gates else 'pass')};"
            )
        self.changed.emit()

    def build_plan(self) -> None:
        """
        Ask the planner for a plan, with whatever packages have been supplied.

        TAGS: gui, planning, plan, execution
        """
        self._deploy.build_plan(
            module_package=self._path(self._module),
            node_archive=self._path(self._node),
        )

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def build_button(self) -> QPushButton:
        """
        The button that builds the plan.

        TAGS: gui, pyside6
        """
        return self._build

    @property
    def plan_view(self) -> PlanView:
        """
        The table of steps.

        TAGS: gui, plan, presentation
        """
        return self._view

    @property
    def summary(self) -> str:
        """
        The one-line description of the plan currently on screen.

        TAGS: gui, plan, summary, presentation
        """
        return self._summary.text()

    @property
    def module_package_field(self) -> QLineEdit:
        """
        The HttpPlatformHandler installer path field.

        TAGS: gui, pyside6, httpplatform, msi
        """
        return self._module

    @property
    def node_archive_field(self) -> QLineEdit:
        """
        The Node runtime archive path field.

        TAGS: gui, pyside6, node, runtime
        """
        return self._node

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    @staticmethod
    def _path(field: QLineEdit) -> Path | None:
        """
        One path field as a `Path`, or None when it is empty.

        TAGS: gui, path, filesystem
        """
        text = field.text().strip()
        return Path(text) if text else None

    def _on_browse(self, field: QLineEdit) -> None:
        """
        Choose a package with the platform picker.

        TAGS: gui, filesystem, ux
        """
        start = field.text().strip() or str(Path.home())
        chosen, _filter = QFileDialog.getOpenFileName(self, "Select a package", start)
        if chosen:
            field.setText(str(Path(chosen)))

    def _on_built(self, planned: object) -> None:
        """
        Draw a plan, with its gated steps naming the gate they wait on.

        TAGS: gui, plan, gate, presentation
        """
        del planned
        current = self._deploy.planned
        if current is not None:
            self._view.show_plan(current.plan.steps, current.gates)
        self.refresh()

    def _on_refused(self, message: str) -> None:
        """
        Put the planner's refusal on screen, verbatim, in place of the table.

        TAGS: gui, plan, error-handling, presentation
        """
        self._view.show_refusal(message)
        self.refresh()
