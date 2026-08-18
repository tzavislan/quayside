"""
Everything this tool has put on the server, and the four things an operator can do about it.

The list is the ownership registry: one row per site quayside created, with the release it serves,
the last health verdict, and how long ago it was deployed. Nothing else on the machine appears
here. Eight other businesses are hosted on that box and none of them are ours to act on, so a
dashboard that listed them would be inviting exactly the mistake this tool exists to prevent.

Above the list sits the drift banner, and it is the most important thing on the page. When the
registry and the server disagree — our site pointed somewhere else, our pool renamed, our site
gone — the difference is shown in full and **nothing is offered that would change it**. There is
no "fix" button and adding one would be a defect: a site of ours that moved means a person moved
it, and putting it back silently would undo whatever they were doing and hide that it happened.

The actions divide into three that are cheap and one that is not. Health check, tail log and open
journal only read. Redeploy performs nothing here at all — it hands off to the deploy wizard, which
already asks every question a redeployment needs. Rollback is the one that changes a live site, so
it is a two-step: the plan is built and shown in full, with the exact commands each step would run,
and the Apply button stays disabled until every phrase the proposal asks for has been typed back.
A one-click rollback would be a single mis-click away from cutting over somebody's production site
during business hours.

TAGS: gui, pyside6, layout, ownership-registry, drift-detection, rollback, health, ux
LINKS:
- src/quayside/controllers/dashboard_controller.py — every action on this page goes through it
- src/quayside/controllers/dashboard_state.py — builds the tables and the rollback proposal
- src/quayside/ui/widgets/health_badge.py — the pill beside the selected deployment
- src/quayside/ui/widgets/evidence_table.py — the grid the deployment and plan tables are drawn in
- src/quayside/ui/widgets/snapshot_header.py — the target, age and Refresh banner at the top
- src/quayside/ui/pages/README.md — the page contract this implements
"""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from quayside.controllers.app_controller import AppController
from quayside.controllers.dashboard_controller import DashboardController
from quayside.controllers.dashboard_state import (
    LogTail,
    RollbackProposal,
    health_severity,
    plan_table,
)
from quayside.ui.theme import severity_color
from quayside.ui.widgets.evidence_table import EvidenceTable
from quayside.ui.widgets.health_badge import HealthBadge
from quayside.ui.widgets.snapshot_header import SnapshotHeader

__all__ = ["ACTION_KEYS", "DRIFT_NOTE", "DeploymentsPage"]

# The five row actions, in the order they appear. Reading actions first and the one that changes a
# live site last, so the dangerous button is never the one under the cursor by default.
ACTION_KEYS: tuple[tuple[str, str], ...] = (
    ("health", "Health check"),
    ("log", "Tail log"),
    ("journal", "Open journal"),
    ("redeploy", "Redeploy..."),
    ("rollback", "Roll back to previous..."),
)

DRIFT_NOTE = (
    "Drift is reported and never corrected. Each line below is a difference between what the "
    "registry recorded and what the server reports now, which means a person changed something. "
    "This page offers nothing that would put it back: that decision is yours, and silently "
    "reverting it would destroy whatever it was for."
)

_NO_SELECTION = "Select a deployment to act on it."


class DeploymentsPage(QWidget):
    """
    The deployment list, the drift banner, the five actions, and the rollback under review.

    Constructed with the session's `AppController`, per the page contract. A `DashboardController`
    is built for it unless one is supplied, which is how a test drives the page against a temporary
    journal root instead of the developer's own.

    TAGS: gui, pyside6, layout, ownership-registry, rollback
    LINKS:
    - src/quayside/ui/main_window.py — registers this page as the fourth pipeline stage
    """

    redeploy_requested = Signal(str)

    def __init__(
        self,
        controller: AppController,
        dashboard: DashboardController | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("deploymentsPage")
        self._app = controller
        self._dashboard = dashboard if dashboard is not None else DashboardController(
            controller, parent=self
        )
        self._notice = ""
        self._fields: dict[str, QLineEdit] = {}

        self._header = SnapshotHeader()
        self._drift = QFrame()
        self._drift_title = QLabel()
        self._drift_body = QLabel()
        self._table = EvidenceTable()
        self._selected = QLabel(_NO_SELECTION)
        self._badge = HealthBadge()
        self._buttons: dict[str, QPushButton] = {}
        self._tabs = QTabWidget()
        self._rollback_summary = QLabel()
        self._plan = EvidenceTable()
        self._confirmations = QFormLayout()
        self._apply = QPushButton("Apply rollback")
        self._discard = QPushButton("Discard")
        self._journal = EvidenceTable()
        self._logs = QLabel()

        self._build_layout()
        self._connect_signals()
        self._render()

    # ----------------------------------------------------------------------------------
    # Construction
    # ----------------------------------------------------------------------------------

    def _build_layout(self) -> None:
        """
        Header, drift banner, list, selection strip, actions, and the three detail tabs.

        TAGS: gui, layout
        """
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)
        layout.addWidget(self._header)
        layout.addWidget(self._build_drift())
        layout.addWidget(self._table, 3)
        layout.addLayout(self._build_actions())
        layout.addWidget(self._build_tabs(), 4)

    def _build_drift(self) -> QFrame:
        """
        The banner that reports divergence and offers nothing that would change it.

        Deliberately made of labels alone. A button here would be a button that edits a production
        server to match a record, which is the one thing this project promises never to do on its
        own; keeping the widget incapable of it is stronger than remembering not to add one.

        TAGS: gui, layout, drift-detection, safety
        """
        self._drift.setObjectName("driftBanner")
        self._drift.setProperty("panel", "true")
        self._drift_title.setObjectName("driftTitle")
        self._drift_title.setWordWrap(True)
        self._drift_body.setObjectName("driftBody")
        self._drift_body.setWordWrap(True)
        self._drift_body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        note = QLabel(DRIFT_NOTE)
        note.setWordWrap(True)
        note.setProperty("muted", "true")

        inner = QVBoxLayout(self._drift)
        inner.setContentsMargins(14, 12, 14, 12)
        inner.setSpacing(6)
        inner.addWidget(self._drift_title)
        inner.addWidget(self._drift_body)
        inner.addWidget(note)
        self._drift.hide()
        return self._drift

    def _build_actions(self) -> QHBoxLayout:
        """
        The selection strip and the five buttons, all disabled until a row is chosen.

        TAGS: gui, layout, ux
        """
        self._selected.setObjectName("selectedDeployment")
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(8)
        row.addWidget(self._selected)
        row.addWidget(self._badge)
        row.addStretch(1)
        for key, label in ACTION_KEYS:
            button = QPushButton(label)
            button.setObjectName(f"{key}Button")
            button.setEnabled(False)
            self._buttons[key] = button
            row.addWidget(button)
        self._buttons["rollback"].setToolTip(
            "Builds the rollback plan and shows it. Nothing is sent to the server until every "
            "confirmation below the plan has been typed."
        )
        return row

    def _build_tabs(self) -> QTabWidget:
        """
        Three detail views: the rollback under review, the journal, and the log files.

        TAGS: gui, layout, navigation
        """
        self._tabs.setObjectName("deploymentTabs")
        self._tabs.setDocumentMode(True)
        self._tabs.addTab(self._build_rollback_tab(), "Rollback review")

        journal_holder = QWidget()
        journal_layout = QVBoxLayout(journal_holder)
        journal_layout.setContentsMargins(12, 12, 12, 12)
        journal_layout.addWidget(self._journal)
        self._tabs.addTab(journal_holder, "Journal")

        self._logs.setObjectName("logSummary")
        self._logs.setWordWrap(True)
        self._logs.setAlignment(Qt.AlignmentFlag.AlignTop)
        self._logs.setText(
            "Tail log reads the newest stdout file for the selected deployment into the log pane "
            "below."
        )
        log_holder = QWidget()
        log_layout = QVBoxLayout(log_holder)
        log_layout.setContentsMargins(12, 12, 12, 12)
        log_layout.addWidget(self._logs)
        log_layout.addStretch(1)
        self._tabs.addTab(log_holder, "Log files")
        return self._tabs

    def _build_rollback_tab(self) -> QWidget:
        """
        The proposal: what it would do, every step of it, and the phrases that unlock it.

        TAGS: gui, layout, rollback, gate, approval
        """
        self._rollback_summary.setObjectName("rollbackSummary")
        self._rollback_summary.setWordWrap(True)
        self._rollback_summary.setText(
            "No rollback proposed. Choose a deployment and press Roll back to previous; the plan "
            "appears here for review before anything runs."
        )
        self._apply.setObjectName("applyRollbackButton")
        self._apply.setProperty("primary", "true")
        self._apply.setEnabled(False)
        self._discard.setObjectName("discardRollbackButton")
        self._discard.setEnabled(False)

        buttons = QHBoxLayout()
        buttons.setContentsMargins(0, 0, 0, 0)
        buttons.addStretch(1)
        buttons.addWidget(self._discard)
        buttons.addWidget(self._apply)

        holder = QWidget()
        inner = QVBoxLayout(holder)
        inner.setContentsMargins(12, 12, 12, 12)
        inner.setSpacing(10)
        inner.addWidget(self._rollback_summary)
        inner.addWidget(self._plan, 1)
        inner.addLayout(self._confirmations)
        inner.addLayout(buttons)
        return holder

    def _connect_signals(self) -> None:
        """
        Wire the buttons to the controller and every controller signal to the view it updates.

        TAGS: gui, controllers, navigation
        """
        self._header.refresh_requested.connect(self.refresh)
        self._table.table.itemSelectionChanged.connect(self._on_selection_changed)
        self._buttons["health"].clicked.connect(self.check_health)
        self._buttons["log"].clicked.connect(self.tail_log)
        self._buttons["journal"].clicked.connect(self.open_journal)
        self._buttons["redeploy"].clicked.connect(self.redeploy)
        self._buttons["rollback"].clicked.connect(self.roll_back)
        self._apply.clicked.connect(self.apply_rollback)
        self._discard.clicked.connect(self._dashboard.discard_rollback)

        self._dashboard.started.connect(self._on_started)
        self._dashboard.loaded.connect(self._on_loaded)
        self._dashboard.failed.connect(self._on_failed)
        self._dashboard.health_checked.connect(self._on_health_checked)
        self._dashboard.journal_loaded.connect(self._on_journal_loaded)
        self._dashboard.log_tailed.connect(self._on_log_tailed)
        self._dashboard.rollback_proposed.connect(self._on_rollback_proposed)
        self._dashboard.rollback_discarded.connect(self._clear_rollback)
        self._dashboard.rollback_applied.connect(self._on_rollback_applied)
        self._dashboard.redeploy_requested.connect(self.redeploy_requested)

    # ----------------------------------------------------------------------------------
    # What a caller and a test reach for
    # ----------------------------------------------------------------------------------

    @property
    def dashboard(self) -> DashboardController:
        """
        The controller that owns this stage's reading of the server.

        TAGS: gui, controllers
        """
        return self._dashboard

    @property
    def header(self) -> SnapshotHeader:
        """
        The banner naming the server and the age of the reading.

        TAGS: gui, presentation
        """
        return self._header

    @property
    def table(self) -> EvidenceTable:
        """
        The deployment list.

        TAGS: gui, presentation
        """
        return self._table

    @property
    def drift_banner(self) -> QFrame:
        """
        The drift panel, hidden when the registry and the server agree.

        TAGS: gui, drift-detection, presentation
        """
        return self._drift

    @property
    def drift_text(self) -> str:
        """
        The findings currently listed in the banner.

        TAGS: gui, drift-detection, presentation
        """
        return self._drift_body.text()

    @property
    def badge(self) -> HealthBadge:
        """
        The health pill for the selected deployment.

        TAGS: gui, health, presentation
        """
        return self._badge

    @property
    def plan(self) -> EvidenceTable:
        """
        The step-by-step view of the rollback under review.

        TAGS: gui, rollback, plan, presentation
        """
        return self._plan

    @property
    def journal(self) -> EvidenceTable:
        """
        The journal view for the selected deployment.

        TAGS: gui, journal, presentation
        """
        return self._journal

    @property
    def log_summary(self) -> str:
        """
        What the Log files tab currently says.

        TAGS: gui, httpplatform, stdout, presentation
        """
        return self._logs.text()

    @property
    def apply_button(self) -> QPushButton:
        """
        The button that runs a reviewed rollback, disabled until it is confirmed.

        TAGS: gui, rollback, gate
        """
        return self._apply

    @property
    def confirmation_fields(self) -> dict[str, QLineEdit]:
        """
        One input per phrase the proposal asks for, keyed the way the controller keys them.

        TAGS: gui, rollback, gate, confirmation
        """
        return dict(self._fields)

    def button(self, key: str) -> QPushButton | None:
        """
        One action button by key, or None when the key is not one of the five.

        TAGS: gui, lookup
        """
        return self._buttons.get(key)

    def selected_site(self) -> str:
        """
        The site named in the selected row, or an empty string when nothing is selected.

        Read from the row's own text rather than from an index into the registry, because the table
        sorts and an index that happened to be right would quietly start acting on another site.

        TAGS: gui, lookup, safety
        """
        row = self._table.table.currentRow()
        names = self._table.column_texts("Site")
        return names[row] if 0 <= row < len(names) else ""

    def select_site(self, name: str) -> bool:
        """
        Select one deployment by name, reporting whether it was on the list.

        TAGS: gui, navigation, lookup
        """
        for row, candidate in enumerate(self._table.column_texts("Site")):
            if candidate == name:
                self._table.table.selectRow(row)
                return True
        return False

    # ----------------------------------------------------------------------------------
    # Actions
    # ----------------------------------------------------------------------------------

    def refresh(self) -> None:
        """
        Read the ownership registry and the server again.

        TAGS: gui, ownership-registry, execution
        """
        self._dashboard.refresh()

    def check_health(self) -> None:
        """
        Ask the selected site for a page over loopback.

        TAGS: gui, health, verification
        """
        self._dashboard.check_health(self.selected_site())

    def tail_log(self) -> None:
        """
        Read the selected deployment's newest stdout log into the log pane.

        TAGS: gui, httpplatform, stdout
        """
        self._dashboard.tail_log(self.selected_site())

    def open_journal(self) -> None:
        """
        Render the local apply history for the selected deployment.

        TAGS: gui, journal, audit-trail
        """
        self._dashboard.open_journal(self.selected_site())

    def redeploy(self) -> None:
        """
        Hand the selected deployment to the deploy stage.

        TAGS: gui, deployment, navigation
        """
        self._dashboard.request_redeploy(self.selected_site())

    def roll_back(self) -> None:
        """
        Build the rollback plan for the selected deployment and show it for review.

        Nothing is sent to the server here — this only plans, which performs no I/O at all.

        TAGS: gui, rollback, planning, safety
        """
        self._dashboard.prepare_rollback(self.selected_site())

    def apply_rollback(self) -> None:
        """
        Run the reviewed rollback, handing over exactly what was typed into each field.

        The page does not decide whether the phrases are right. It passes them on, and the
        controller — and then the executor — refuse if they are not.

        TAGS: gui, rollback, gate, confirmation, execution
        """
        proposal = self._dashboard.proposal
        if proposal is None:
            return
        typed = {key: field.text() for key, field in self._fields.items()}
        self._dashboard.apply_rollback(proposal, typed)

    # ----------------------------------------------------------------------------------
    # Rendering
    # ----------------------------------------------------------------------------------

    def _render(self) -> None:
        """
        Redraw the header, the drift banner and the deployment list from the current reading.

        TAGS: gui, presentation, layout
        """
        self._render_header()
        self._render_drift()
        self._table.show_table(self._dashboard.deployments())
        self._on_selection_changed()

    def _render_header(self) -> None:
        """
        The three header lines, with a failure taking the summary line and never the age.

        TAGS: gui, presentation, failure-messages
        """
        text, severity = self._dashboard.age_line()
        self._header.set_target(self._dashboard.target_line())
        self._header.set_age(text, severity)
        if self._notice:
            self._header.set_summary(self._notice, "fail")
        else:
            self._header.set_summary(self._dashboard.summary_line())

    def _render_drift(self) -> None:
        """
        Show or hide the banner, and colour its headline with the severity drift carries.

        TAGS: gui, drift-detection, presentation, contrast
        """
        headline, severity = self._dashboard.drift_summary()
        findings = self._dashboard.drift_findings()
        self._drift.setVisible(bool(findings))
        if not findings:
            return
        self._drift_title.setText(headline)
        self._drift_title.setStyleSheet(f"color: {severity_color(severity)}; font-weight: 600;")
        self._drift_body.setText("\n".join(f"- {line}" for line in findings))

    def _render_selection(self, site: str) -> None:
        """
        Name the selected deployment, colour its health pill, and enable the five actions.

        TAGS: gui, health, presentation, ux
        """
        record = self._dashboard.record(site) if site else None
        for button in self._buttons.values():
            button.setEnabled(record is not None)
        if record is None:
            self._selected.setText(_NO_SELECTION)
            self._badge.clear_state()
            return
        self._selected.setText(f"{record.site_name} - {record.deploy_root}")
        self._badge.set_state(
            record.health.label,
            health_severity(record.health),
            f"Last recorded health for {record.site_name}.",
        )
        self._buttons["rollback"].setEnabled(record.previous_release is not None)

    def _show_confirmations(self, proposal: RollbackProposal) -> None:
        """
        Build one input per phrase this proposal asks for, replacing whatever was there.

        Rebuilt rather than reused: a field left over from a previous proposal could carry a phrase
        that is still correct for a rollback nobody is looking at any more.

        TAGS: gui, rollback, gate, confirmation, layout
        """
        while self._confirmations.rowCount():
            self._confirmations.removeRow(0)
        self._fields = {}
        for prompt in proposal.prompts:
            field = QLineEdit()
            field.setObjectName(f"confirm_{prompt.key}")
            field.setPlaceholderText(prompt.expected_phrase)
            field.setToolTip(prompt.body)
            field.textChanged.connect(self._on_confirmation_typed)
            self._fields[prompt.key] = field
            self._confirmations.addRow(QLabel(f"{prompt.title} — type: {prompt.expected_phrase}"),
                                       field)
        self._on_confirmation_typed()

    def _clear_rollback(self) -> None:
        """
        Empty the review tab and lock the Apply button again.

        TAGS: gui, rollback, layout
        """
        while self._confirmations.rowCount():
            self._confirmations.removeRow(0)
        self._fields = {}
        self._apply.setEnabled(False)
        self._discard.setEnabled(False)
        self._rollback_summary.setText("No rollback proposed.")
        self._plan.show_table(_EMPTY_PLAN)

    # ----------------------------------------------------------------------------------
    # Slots
    # ----------------------------------------------------------------------------------

    def _on_selection_changed(self) -> None:
        """
        Follow the selection: rename the strip, recolour the badge, re-enable the actions.

        TAGS: gui, navigation, ux
        """
        self._render_selection(self.selected_site())

    def _on_started(self) -> None:
        """
        Show work in flight.

        TAGS: gui, execution, ux
        """
        self._notice = ""
        self._header.set_busy(True)

    def _on_loaded(self, state: object) -> None:
        """
        Redraw everything from a completed reading.

        The reading arrives on the signal and is deliberately not unpacked here: the controller
        holds it, and a page that built its own model out of engine objects would be a second place
        where those judgements are made.

        TAGS: gui, ownership-registry, presentation
        """
        del state
        self._notice = ""
        self._header.set_busy(False)
        selected = self.selected_site()
        self._render()
        if selected:
            self.select_site(selected)

    def _on_failed(self, message: str, exc: object) -> None:
        """
        Report a refusal or a failure in the header, leaving the list on screen.

        TAGS: gui, error-handling, presentation
        """
        del exc
        self._notice = message
        self._header.set_busy(False)
        self._render_header()

    def _on_health_checked(self, site: str, reading: object) -> None:
        """
        Put a fresh verdict on the badge, with what the probe actually saw behind it.

        TAGS: gui, health, verification, presentation
        """
        del reading
        record = self._dashboard.record(site)
        if record is None or site != self.selected_site():
            return
        self._badge.set_state(record.health.label, health_severity(record.health),
                              f"Loopback probe for {site}. The full reading is in the log.")

    def _on_journal_loaded(self, site: str, model: object) -> None:
        """
        Show one deployment's apply history and bring the tab forward.

        TAGS: gui, journal, audit-trail, navigation
        """
        del site
        self._journal.show_table(model)
        self._tabs.setCurrentIndex(1)

    def _on_log_tailed(self, site: str, tail: object) -> None:
        """
        Say which files exist and why there is only one worth reading; the lines go to the log.

        TAGS: gui, httpplatform, stdout, presentation
        """
        if not isinstance(tail, LogTail):
            return
        self._logs.setText(f"{site}\n\n{tail.summary}")
        self._tabs.setCurrentIndex(2)

    def _on_rollback_proposed(self, proposal: object) -> None:
        """
        Show a built plan for review and bring the review tab forward.

        TAGS: gui, rollback, plan, approval
        """
        if not isinstance(proposal, RollbackProposal):
            return
        self._rollback_summary.setText(proposal.summary)
        self._plan.show_table(plan_table(proposal.planned))
        self._show_confirmations(proposal)
        self._discard.setEnabled(True)
        self._tabs.setCurrentIndex(0)

    def _on_confirmation_typed(self) -> None:
        """
        Unlock Apply only when every phrase the controller is waiting for has been typed.

        TAGS: gui, rollback, gate, confirmation, safety
        """
        proposal = self._dashboard.proposal
        if proposal is None:
            self._apply.setEnabled(False)
            return
        typed = {key: field.text() for key, field in self._fields.items()}
        self._apply.setEnabled(not self._dashboard.outstanding_confirmations(proposal, typed))

    def _on_rollback_applied(self, result: object) -> None:
        """
        Clear the review once a rollback has run, whichever way it ended.

        TAGS: gui, rollback, result
        """
        del result
        self._clear_rollback()
        self._render()


class _EmptyPlan:
    """
    The placeholder model the plan grid shows when no rollback is under review.

    A tiny local shape rather than a controller call: there is no plan to describe, and asking the
    controller for a model of nothing would be asking it to invent one.

    TAGS: gui, presentation, value-object
    """

    key = "plan"
    title = "Plan"
    columns: tuple[str, ...] = ("#", "Step", "Risk", "Reversible", "Commands")
    rows: tuple[tuple[object, ...], ...] = ()
    note = ""
    empty_note = "No rollback is under review."


_EMPTY_PLAN = _EmptyPlan()
